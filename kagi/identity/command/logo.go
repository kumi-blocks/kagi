package command

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type ReplaceLogoInput struct {
	Actor   domain.Actor
	Variant domain.LogoVariant
	Image   []byte
}

type ReplaceLogo struct{ d Deps }

func NewReplaceLogo(d Deps) *ReplaceLogo { return &ReplaceLogo{d: d} }

// Execute sanitizes the upload, stores it under a key of its own sha256 and points the brand at it; the file it
// replaces is removed only after the brand no longer points at it (ADR 33 decision 4).
func (uc *ReplaceLogo) Execute(ctx context.Context, in ReplaceLogoInput) (branding domain.Branding, err error) {
	ctx, span := startSpan(ctx, "replace_logo")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionBrandingUpdated, targetType: domain.TargetLoginSettings, targetID: "branding"}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		err = uc.d.checkLogoWrite(ctx, tenantID, in.Actor)
	}
	var logo domain.SanitizedLogo
	if err == nil {
		logo, err = domain.SanitizeLogo(in.Variant, in.Image)
	}
	if err == nil {
		branding, err = uc.d.Directory.FindBranding(ctx, tenantID)
	}
	previous := branding.FindLogo(in.Variant)
	c.details = buildLogoDetails(in.Variant, previous, &logo.Logo)
	if err == nil && (previous == nil || previous.Key != logo.Key) {
		err = uc.store(ctx, tenantID, in.Variant, logo)
	}
	if err = uc.d.finish(ctx, c, err, nil); err != nil {
		return domain.Branding{}, err
	}
	if previous != nil && previous.Key != logo.Key {
		uc.d.deleteLogoFile(ctx, tenantID, previous.Key)
	}
	stored := logo.Logo
	if in.Variant == domain.LogoDark {
		branding.LogoDark = &stored
	} else {
		branding.Logo = &stored
	}
	return branding, nil
}

func (uc *ReplaceLogo) store(ctx context.Context, tenantID ids.UUID, variant domain.LogoVariant, logo domain.SanitizedLogo) error {
	if err := uc.d.Logos.PutLogo(ctx, tenantID, logo); err != nil {
		return err
	}
	stored := logo.Logo
	if err := uc.d.Directory.SaveLogo(ctx, tenantID, variant, &stored); err != nil {
		uc.d.deleteLogoFile(ctx, tenantID, logo.Key)
		return err
	}
	return nil
}

type DeleteLogoInput struct {
	Actor   domain.Actor
	Variant domain.LogoVariant
}

type DeleteLogo struct{ d Deps }

func NewDeleteLogo(d Deps) *DeleteLogo { return &DeleteLogo{d: d} }

// Execute takes the brand back to the name alone for the variant and removes the file; a variant without a logo
// answers NotFound.
func (uc *DeleteLogo) Execute(ctx context.Context, in DeleteLogoInput) (err error) {
	ctx, span := startSpan(ctx, "delete_logo")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionBrandingUpdated, targetType: domain.TargetLoginSettings, targetID: "branding"}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		err = uc.d.checkLogoWrite(ctx, tenantID, in.Actor)
	}
	var branding domain.Branding
	if err == nil {
		branding, err = uc.d.Directory.FindBranding(ctx, tenantID)
	}
	previous := branding.FindLogo(in.Variant)
	if err == nil && previous == nil {
		err = errs.Newf(errs.NotFound, "the brand has no %s logo", in.Variant)
	}
	c.details = buildLogoDetails(in.Variant, previous, nil)
	if err == nil {
		err = uc.d.Directory.SaveLogo(ctx, tenantID, in.Variant, nil)
	}
	if err = uc.d.finish(ctx, c, err, nil); err != nil {
		return err
	}
	uc.d.deleteLogoFile(ctx, tenantID, previous.Key)
	return nil
}

// checkLogoWrite refuses a logo change without a branding bucket, and a person's change without the second factor
// when the tenant asks for it, as every kagi:branding:write does.
func (d Deps) checkLogoWrite(ctx context.Context, tenantID ids.UUID, actor domain.Actor) error {
	if d.Logos == nil {
		return errs.New(domain.ErrLogoUploadOff, "the installation has no KAGI_BRANDING_BUCKET")
	}
	return d.checkStepUp(ctx, tenantID, actor)
}

// deleteLogoFile is best effort: the brand no longer points at the file, so a failure only leaves it behind.
func (d Deps) deleteLogoFile(ctx context.Context, tenantID ids.UUID, key string) {
	if err := d.Logos.DeleteLogo(ctx, tenantID, key); err != nil {
		d.Logger.WarnContext(ctx, "the logo file the brand no longer uses stays in the bucket", "key", key, "error", err)
	}
}

// buildLogoDetails is what the audit fact says of the change: the variant and the sha256 before and after.
func buildLogoDetails(variant domain.LogoVariant, before, after *domain.Logo) map[string]any {
	details := map[string]any{"logo": string(variant), "sha256_before": "", "sha256_after": ""}
	if before != nil {
		details["sha256_before"] = before.Version
	}
	if after != nil {
		details["sha256_after"] = after.Version
	}
	return details
}
