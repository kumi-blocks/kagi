package command

import (
	"context"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type CreateAppInput struct {
	Actor  domain.Actor
	Name   string
	Scopes []string
}

type CreateApp struct{ d Deps }

func NewCreateApp(d Deps) *CreateApp { return &CreateApp{d: d} }

// Execute creates a client credentials app; the answer holds the only copy of its secret.
func (uc *CreateApp) Execute(ctx context.Context, in CreateAppInput) (app domain.App, err error) {
	ctx, span := startSpan(ctx, "create_app")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionAppCreated, targetType: domain.TargetApp}
	tenantID, err := readTenantID(ctx)
	scopes := domain.NormalizeScopes(in.Scopes)
	if err == nil {
		err = uc.d.Catalog.ValidateScopes(scopes)
	}
	if err == nil {
		err = uc.d.checkGrant(ctx, tenantID, in.Actor, domain.BuildAppHolder(uc.d.isPlatform(tenantID)), scopes, scopes)
	}
	if err == nil {
		app, err = addM2MApp(ctx, uc.d, tenantID, in.Name, scopes)
		c.targetID = app.AppID
	}
	return app, uc.d.finish(ctx, c, err, func(ctx context.Context) error { return uc.d.publishAppName(ctx, app) })
}

type ReplaceAppScopesInput struct {
	Actor  domain.Actor
	AppID  string
	Scopes []string
}

type ReplaceAppScopes struct{ d Deps }

func NewReplaceAppScopes(d Deps) *ReplaceAppScopes { return &ReplaceAppScopes{d: d} }

// Execute changes the scopes of the app's next tokens; the current ones expire with theirs.
func (uc *ReplaceAppScopes) Execute(ctx context.Context, in ReplaceAppScopesInput) (app domain.App, err error) {
	ctx, span := startSpan(ctx, "replace_app_scopes")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionAppScopesUpdated, targetType: domain.TargetApp, targetID: in.AppID}
	tenantID, err := readTenantID(ctx)
	scopes := domain.NormalizeScopes(in.Scopes)
	if err == nil {
		err = uc.d.Catalog.ValidateScopes(scopes)
	}
	if err == nil {
		app, err = findM2MApp(ctx, uc.d, in.AppID)
	}
	if err == nil {
		err = uc.d.checkGrant(ctx, tenantID, in.Actor, domain.BuildAppHolder(uc.d.isPlatform(tenantID)), scopes, listAdded(scopes, app.Scopes))
	}
	if err == nil {
		app.Scopes = scopes
		err = uc.d.Directory.UpdateApp(ctx, app)
	}
	return app, uc.d.finish(ctx, c, err, nil)
}

type RotateAppSecretInput struct {
	Actor domain.Actor
	AppID string
	// Overlap is how long the current secret still works; zero ends it at once.
	Overlap time.Duration
}

type RotateAppSecret struct{ d Deps }

func NewRotateAppSecret(d Deps) *RotateAppSecret { return &RotateAppSecret{d: d} }

// Execute gives the app a new secret; the answer holds its only copy. The new secret is a way in as the app, so the
// caller holds its scopes (ADR 42 rule 9). A secret that stops working here takes the app's tokens with it, because
// nothing tells which secret got each one; the app asks for another with the secret that stays.
func (uc *RotateAppSecret) Execute(ctx context.Context, in RotateAppSecretInput) (app domain.App, err error) {
	ctx, span := startSpan(ctx, "rotate_app_secret")
	defer func() { endSpan(span, err) }()

	c := change{
		actor: in.Actor, action: domain.ActionAppSecretRotated, targetType: domain.TargetApp, targetID: in.AppID,
		details: map[string]any{"overlap_seconds": int64(in.Overlap / time.Second)},
	}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		app, err = findM2MApp(ctx, uc.d, in.AppID)
	}
	if err == nil {
		err = uc.d.checkHeld(ctx, tenantID, in.Actor, app.Scopes)
	}
	var secret string
	if err == nil {
		secret, err = uc.d.generateSecret()
	}
	endsSecret := in.Overlap <= 0 || !app.PreviousSecretExpiresAt.IsZero()
	if err == nil {
		var previousUntil time.Time
		if in.Overlap > 0 {
			previousUntil = uc.d.Clock.Now().Add(in.Overlap).Truncate(time.Second)
		}
		app.ClientSecret, app.PreviousSecretExpiresAt = secret, previousUntil
		err = uc.d.Directory.RotateAppSecret(ctx, app, secret, previousUntil)
	}
	err = uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		if !endsSecret {
			return nil
		}
		return uc.d.recordRevocation(ctx, app.TenantID, "", app.ClientID())
	})
	if err != nil {
		return domain.App{}, err
	}
	return app, nil
}

type EndPreviousAppSecretInput struct {
	Actor domain.Actor
	AppID string
}

type EndPreviousAppSecret struct{ d Deps }

func NewEndPreviousAppSecret(d Deps) *EndPreviousAppSecret { return &EndPreviousAppSecret{d: d} }

// Execute ends the secret from before the last rotation and the app's tokens, which it may have got.
func (uc *EndPreviousAppSecret) Execute(ctx context.Context, in EndPreviousAppSecretInput) (err error) {
	ctx, span := startSpan(ctx, "end_previous_app_secret")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionAppSecretEnded, targetType: domain.TargetApp, targetID: in.AppID}
	app, err := findM2MApp(ctx, uc.d, in.AppID)
	if err == nil {
		err = uc.d.Directory.EndPreviousAppSecret(ctx, app)
	}
	return uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		return uc.d.recordRevocation(ctx, app.TenantID, "", app.ClientID())
	})
}

type DeleteAppInput struct {
	Actor domain.Actor
	AppID string
}

type DeleteApp struct{ d Deps }

func NewDeleteApp(d Deps) *DeleteApp { return &DeleteApp{d: d} }

func (uc *DeleteApp) Execute(ctx context.Context, in DeleteAppInput) (err error) {
	ctx, span := startSpan(ctx, "delete_app")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionAppDeleted, targetType: domain.TargetApp, targetID: in.AppID}
	tenantID, err := readTenantID(ctx)
	var app domain.App
	if err == nil {
		app, err = findM2MApp(ctx, uc.d, in.AppID)
	}
	if err == nil {
		err = uc.d.Directory.DeleteApp(ctx, tenantID, app.AppID)
	}
	return uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		return uc.d.recordRevocation(ctx, app.TenantID, "", app.ClientID())
	})
}

// retire deletes the admin app of the tenant of ctx, or answers NotFound without an audit entry.
func (uc *DeleteApp) retire(ctx context.Context) error {
	if _, err := findM2MApp(ctx, uc.d, domain.RetiredAdminAppID); err != nil {
		return err
	}
	return uc.Execute(ctx, DeleteAppInput{Actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), AppID: domain.RetiredAdminAppID})
}

func addM2MApp(ctx context.Context, d Deps, tenantID ids.UUID, name string, scopes []string) (domain.App, error) {
	id, err := d.IDs.NewV7()
	if err != nil {
		return domain.App{}, err
	}
	secret, err := d.generateSecret()
	if err != nil {
		return domain.App{}, err
	}
	app := domain.BuildM2MApp(tenantID, id.String(), name, secret, scopes)
	app.CreatedAt = d.Clock.Now()
	if err = d.Directory.AddApp(ctx, app); err != nil {
		return domain.App{AppID: app.AppID}, err
	}
	return app, nil
}

// findM2MApp hides the console: it is managed by provisioning, not through the apps API.
func findM2MApp(ctx context.Context, d Deps, appID string) (domain.App, error) {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.App{}, err
	}
	app, err := d.Directory.FindApp(ctx, tenantID, appID)
	if err != nil {
		return domain.App{}, err
	}
	if app.Kind != domain.AppKindM2M {
		return domain.App{}, errs.Newf(errs.NotFound, "app %s not found", appID)
	}
	return app, nil
}
