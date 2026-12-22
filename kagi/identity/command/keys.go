package command

import (
	"context"
	"errors"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// SigningKeys lists and asks for the rotation of the access token ring, which belongs to the installation: only
// the platform tenant reaches it (ADR 14 §5).
type SigningKeys struct {
	d        Deps
	signer   keys.Signer
	keyRepo  domain.SigningKeyRepository
	settings RotationSettings
}

func NewSigningKeys(d Deps, signer keys.Signer, keyRepo domain.SigningKeyRepository, settings RotationSettings) *SigningKeys {
	return &SigningKeys{d: d, signer: signer, keyRepo: keyRepo, settings: settings}
}

func (uc *SigningKeys) requirePlatform(ctx context.Context) error {
	caller, err := readTenantID(ctx)
	if err != nil {
		return err
	}
	if caller != uc.d.Settings.PlatformTenantID {
		return errs.New(errs.InsufficientScope, "only the platform tenant manages the signing keys")
	}
	return nil
}

func (uc *SigningKeys) List(ctx context.Context) (list []domain.SigningKey, err error) {
	ctx, span := startSpan(ctx, "list_signing_keys")
	defer func() { endSpan(span, err) }()

	if err = uc.requirePlatform(ctx); err != nil {
		return nil, err
	}
	versions, err := uc.signer.ListVersions(ctx, uc.settings.Ring)
	if err != nil {
		return nil, err
	}
	cert, err := uc.d.Directory.FindSigningCert(ctx, uc.settings.CertName)
	if err != nil && !errs.HasCode(err, errs.NotFound) {
		return nil, err
	}
	states, err := uc.keyRepo.ListSigningKeys(ctx, uc.settings.Ring)
	if err != nil {
		return nil, err
	}
	byKID := map[string]domain.SigningKeyState{}
	for _, s := range states {
		byKID[s.KID] = s
	}
	list = make([]domain.SigningKey, 0, len(versions))
	for _, v := range versions {
		key := domain.SigningKey{KID: v.KID, Status: domain.KeyRetired}
		state, known := byKID[v.KID]
		if known {
			published := state.PublishedAt
			key.PublishedAt, key.ActivatedAt = &published, state.ActivatedAt
		}
		switch {
		case v.KID == cert.KeyReference:
			key.Status = domain.KeySigning
		case v.KID == cert.PreviousKeyID && known && state.ActivatedAt == nil:
			key.Status = domain.KeyPending
		case v.KID == cert.PreviousKeyID:
			key.Status = domain.KeyPrevious
		case !known:
			key.Status = domain.KeyPending
		}
		list = append(list, key)
	}
	return list, nil
}

type RotateSigningKeyInput struct {
	Actor domain.Actor
}

// Rotate asks the key port for a new version now; the rotation worker pre-publishes it and makes it sign after the
// activation delay, as for a scheduled rotation.
func (uc *SigningKeys) Rotate(ctx context.Context, in RotateSigningKeyInput) (kid string, err error) {
	ctx, span := startSpan(ctx, "request_key_rotation")
	defer func() { endSpan(span, err) }()

	if err = uc.requirePlatform(ctx); err != nil {
		return "", err
	}
	c := change{actor: in.Actor, action: domain.ActionKeyRotationAsked, targetType: domain.TargetSigningKey}
	if err = uc.d.checkStepUp(ctx, uc.d.Settings.PlatformTenantID, in.Actor); err != nil {
		return "", uc.d.finish(ctx, c, err, nil)
	}
	created, err := uc.signer.Rotate(ctx, uc.settings.Ring)
	if errors.Is(err, keys.ErrRejected) {
		err = errs.Wrap(domain.ErrKeyProviderCannotRotate, err, "the key provider does not rotate: add the next key version")
	}
	c.targetID = created.KID
	return created.KID, uc.d.finish(ctx, c, err, nil)
}
