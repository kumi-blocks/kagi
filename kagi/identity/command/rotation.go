package command

import (
	"context"
	"errors"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type RotationSettings struct {
	Ring     string
	CertName string
	// ActivationDelay is how long a new key is only published before it signs, so every JWKS cache has it.
	ActivationDelay time.Duration
	// Interval asks the key port for a new version this long after the current one started signing; zero never asks.
	Interval time.Duration
	// RetireAfter keeps the key that stopped signing published this long after the switch, so every token it signed
	// expires before it leaves the JWKS: the access token TTL plus the largest leeway of a product (ADR 16 D5).
	RetireAfter time.Duration
	// IDTokenRing is the ring of the id token, which the worker rotates on the same Interval; empty leaves it alone.
	IDTokenRing string
}

type RotateSigningKey struct {
	d        Deps
	signer   keys.Signer
	keyRepo  domain.SigningKeyRepository
	settings RotationSettings
}

func NewRotateSigningKey(d Deps, signer keys.Signer, keyRepo domain.SigningKeyRepository, settings RotationSettings) *RotateSigningKey {
	return &RotateSigningKey{d: d, signer: signer, keyRepo: keyRepo, settings: settings}
}

// Execute moves the identity provider's signing cert one step towards the newest version of the key ring
// (ADR-0031 §4): it creates the cert, pre-publishes a new version as the previous key, and after the activation
// delay makes it sign and keeps the old one published. Each run takes at most one step, under a lock on the ring,
// so the worker can run it on every tick and from every replica.
func (uc *RotateSigningKey) Execute(ctx context.Context) (err error) {
	ctx, span := startSpan(ctx, "rotate_signing_key")
	defer func() { endSpan(span, err) }()

	ctx = uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
	if err = uc.signer.EnsureRing(ctx, uc.settings.Ring, keys.ES256); err != nil {
		return err
	}
	return uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		if err := uc.keyRepo.LockSigningRing(ctx, uc.settings.Ring); err != nil {
			return err
		}
		if err := uc.reconcile(ctx); err != nil {
			return err
		}
		return uc.rotateIDTokenRingWhenDue(ctx)
	})
}

// EnsureCert creates the signing cert of an empty database, before anything that signs is served. With one in place it
// asks nothing of the key port, so a restart does not depend on it.
func (uc *RotateSigningKey) EnsureCert(ctx context.Context) error {
	_, err := uc.d.Directory.FindSigningCert(ctx, uc.settings.CertName)
	if errs.HasCode(err, errs.NotFound) {
		return uc.Execute(ctx)
	}
	return err
}

func (uc *RotateSigningKey) reconcile(ctx context.Context) error {
	versions, err := uc.signer.ListVersions(ctx, uc.settings.Ring)
	if err != nil {
		return err
	}
	if len(versions) == 0 {
		return errors.New("rotation: the key ring has no version")
	}
	newest := versions[len(versions)-1].KID
	cert, err := uc.d.Directory.FindSigningCert(ctx, uc.settings.CertName)
	switch {
	case errs.HasCode(err, errs.NotFound):
		return uc.createCert(ctx, newest)
	case err != nil:
		return err
	case cert.KeyReference == newest:
		return uc.rotateWhenDue(ctx, newest)
	case cert.PreviousKeyID != newest:
		return uc.prepublishWhenRetired(ctx, cert, newest)
	default:
		return uc.activateWhenDue(ctx, cert, newest)
	}
}

func (uc *RotateSigningKey) createCert(ctx context.Context, kid string) error {
	if err := uc.d.Directory.AddSigningCert(ctx, domain.SigningCert{Name: uc.settings.CertName, KeyReference: kid}); err != nil {
		return err
	}
	now := uc.d.Clock.Now()
	if err := uc.keyRepo.SaveSigningKey(ctx, domain.SigningKeyState{Ring: uc.settings.Ring, KID: kid, PublishedAt: now, ActivatedAt: &now}); err != nil {
		return err
	}
	uc.d.Logger.InfoContext(ctx, "signing cert created", "kid", kid)
	return uc.recordKeyAudit(ctx, domain.ActionKeyActivated, kid)
}

// prepublishWhenRetired waits for the previous key to retire before kid takes its place in the JWKS: that key
// signed until the current one was activated, and its tokens still live for RetireAfter.
func (uc *RotateSigningKey) prepublishWhenRetired(ctx context.Context, cert domain.SigningCert, kid string) error {
	if cert.PreviousKeyID == "" {
		return uc.prepublish(ctx, cert, kid)
	}
	current, found, err := uc.keyRepo.FindSigningKey(ctx, uc.settings.Ring, cert.KeyReference)
	if err != nil {
		return err
	}
	if found && current.ActivatedAt != nil && uc.d.Clock.Now().Before(current.ActivatedAt.Add(uc.settings.RetireAfter)) {
		uc.d.Logger.DebugContext(ctx, "signing key waits for the previous key to retire", "kid", kid, "previous_kid", cert.PreviousKeyID)
		return nil
	}
	return uc.prepublish(ctx, cert, kid)
}

func (uc *RotateSigningKey) prepublish(ctx context.Context, cert domain.SigningCert, kid string) error {
	cert.PreviousKeyID = kid
	if err := uc.d.Directory.UpdateSigningCert(ctx, cert); err != nil {
		return err
	}
	return uc.recordPrepublished(ctx, cert, kid)
}

// recordPrepublished starts the activation delay of kid and announces it. A run that published the key in the
// identity provider but failed to commit leaves it here, and the next run records it.
func (uc *RotateSigningKey) recordPrepublished(ctx context.Context, cert domain.SigningCert, kid string) error {
	now := uc.d.Clock.Now()
	if err := uc.keyRepo.SaveSigningKey(ctx, domain.SigningKeyState{Ring: uc.settings.Ring, KID: kid, PublishedAt: now}); err != nil {
		return err
	}
	rotation := domain.KeyRotation{TenantID: uc.d.Settings.PlatformTenantID, KID: kid, PreviousKID: cert.KeyReference, ActivatesAt: now.Add(uc.settings.ActivationDelay)}
	if err := uc.d.Events.RecordKeyRotation(ctx, rotation); err != nil {
		return err
	}
	uc.d.Logger.InfoContext(ctx, "signing key pre-published", "kid", kid, "activates_at", rotation.ActivatesAt)
	return uc.recordKeyAudit(ctx, domain.ActionKeyPrepublished, kid)
}

func (uc *RotateSigningKey) activateWhenDue(ctx context.Context, cert domain.SigningCert, kid string) error {
	state, found, err := uc.keyRepo.FindSigningKey(ctx, uc.settings.Ring, kid)
	if err != nil {
		return err
	}
	now := uc.d.Clock.Now()
	if !found {
		return uc.recordPrepublished(ctx, cert, kid)
	}
	if now.Before(state.PublishedAt.Add(uc.settings.ActivationDelay)) {
		return nil
	}
	cert.KeyReference, cert.PreviousKeyID = kid, cert.KeyReference
	if err = uc.d.Directory.UpdateSigningCert(ctx, cert); err != nil {
		return err
	}
	state.ActivatedAt = &now
	if err = uc.keyRepo.SaveSigningKey(ctx, state); err != nil {
		return err
	}
	uc.d.Logger.InfoContext(ctx, "signing key activated", "kid", kid, "previous_kid", cert.PreviousKeyID)
	return uc.recordKeyAudit(ctx, domain.ActionKeyActivated, kid)
}

// rotateWhenDue asks the key port for a new version; the next run pre-publishes it. The local provider cannot
// rotate: the operator adds the next v<n>.pem instead, which this run then finds.
func (uc *RotateSigningKey) rotateWhenDue(ctx context.Context, kid string) error {
	if uc.settings.Interval <= 0 {
		return nil
	}
	state, found, err := uc.keyRepo.FindSigningKey(ctx, uc.settings.Ring, kid)
	if err != nil {
		return err
	}
	now := uc.d.Clock.Now()
	if !found || state.ActivatedAt == nil {
		return uc.keyRepo.SaveSigningKey(ctx, domain.SigningKeyState{Ring: uc.settings.Ring, KID: kid, PublishedAt: now, ActivatedAt: &now})
	}
	if now.Before(state.ActivatedAt.Add(uc.settings.Interval)) {
		return nil
	}
	created, err := uc.signer.Rotate(ctx, uc.settings.Ring)
	if errors.Is(err, keys.ErrRejected) {
		uc.d.Logger.WarnContext(ctx, "key provider does not rotate; add the next key version", "ring", uc.settings.Ring, "error", err)
		return nil
	}
	if err != nil {
		return err
	}
	uc.d.Logger.InfoContext(ctx, "signing key version created", "kid", created.KID)
	return nil
}

// rotateIDTokenRingWhenDue asks the key port for a new id token version Interval after the newest one was created;
// the identity provider pre-publishes it by its creation time.
func (uc *RotateSigningKey) rotateIDTokenRingWhenDue(ctx context.Context) error {
	if uc.settings.Interval <= 0 || uc.settings.IDTokenRing == "" {
		return nil
	}
	versions, err := uc.signer.ListVersions(ctx, uc.settings.IDTokenRing)
	if err != nil {
		return err
	}
	var newest time.Time
	for _, v := range versions {
		if v.CreatedAt.After(newest) {
			newest = v.CreatedAt
		}
	}
	if uc.d.Clock.Now().Before(newest.Add(uc.settings.Interval)) {
		return nil
	}
	created, err := uc.signer.Rotate(ctx, uc.settings.IDTokenRing)
	if errors.Is(err, keys.ErrRejected) {
		uc.d.Logger.WarnContext(ctx, "key provider does not rotate; add the next id token key version", "ring", uc.settings.IDTokenRing, "error", err)
		return nil
	}
	if err != nil {
		return err
	}
	uc.d.Logger.InfoContext(ctx, "id token key version created", "kid", created.KID)
	return nil
}

func (uc *RotateSigningKey) recordKeyAudit(ctx context.Context, action, kid string) error {
	c := change{actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), action: action, targetType: domain.TargetSigningKey, targetID: kid}
	return uc.d.recordAudit(ctx, c, domain.ResultSuccess, "")
}
