package command

import (
	"context"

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
	if err == nil {
		err = uc.d.checkStepUp(ctx, tenantID, in.Actor)
	}
	scopes := domain.NormalizeScopes(in.Scopes)
	if err == nil {
		err = uc.d.Catalog.ValidateScopes(scopes)
	}
	if err == nil {
		err = uc.d.checkGrant(ctx, tenantID, in.Actor, scopes)
	}
	if err == nil {
		app, err = addM2MApp(ctx, uc.d, tenantID, in.Name, scopes)
		c.targetID = app.AppID
	}
	return app, uc.d.finish(ctx, c, err, nil)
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
	if err == nil {
		err = uc.d.checkStepUp(ctx, tenantID, in.Actor)
	}
	scopes := domain.NormalizeScopes(in.Scopes)
	if err == nil {
		err = uc.d.Catalog.ValidateScopes(scopes)
	}
	if err == nil {
		app, err = findM2MApp(ctx, uc.d, in.AppID)
	}
	if err == nil {
		err = uc.d.checkGrant(ctx, tenantID, in.Actor, listAdded(scopes, app.Scopes))
	}
	if err == nil {
		app.Scopes = scopes
		err = uc.d.Directory.UpdateApp(ctx, app)
	}
	return app, uc.d.finish(ctx, c, err, nil)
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
	if err == nil {
		err = uc.d.checkStepUp(ctx, tenantID, in.Actor)
	}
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

type CreateAdminAppInput struct {
	Actor    domain.Actor
	TenantID ids.UUID
	Name     string
}

type CreateAdminApp struct{ d Deps }

func NewCreateAdminApp(d Deps) *CreateAdminApp { return &CreateAdminApp{d: d} }

// Execute lets a platform operator give a tenant an app with the tenant-admin profile, so the tenant can manage its
// own identities. The caller must be in the platform tenant; the target must be provisioned and active. The audit
// goes to the target tenant, whose admins must see who acted on it, and to the platform's trail (ADR 41 section 7). The
// operator grants into another tenant, so what it holds in the platform tenant is not compared (ADR 26).
func (uc *CreateAdminApp) Execute(ctx context.Context, in CreateAdminAppInput) (app domain.App, err error) {
	ctx, span := startSpan(ctx, "create_admin_app")
	defer func() { endSpan(span, err) }()

	caller, err := readTenantID(ctx)
	if err != nil {
		return domain.App{}, err
	}
	if caller != uc.d.Settings.PlatformTenantID {
		return domain.App{}, errs.New(errs.InsufficientScope, "only the platform tenant creates admin apps for other tenants")
	}
	target, err := uc.d.Tenants.GetTenant(ctx, in.TenantID)
	if err == nil && !target.IsUsable() {
		err = errs.Newf(errs.NotFound, "tenant %s is not provisioned or is suspended", in.TenantID)
	}
	if err != nil {
		return domain.App{}, err
	}
	admin, _ := uc.d.Catalog.FindProfile(domain.ProfileTenantAdmin)
	if err = uc.d.Catalog.CheckGrantable(admin.Scopes, false); err != nil {
		return domain.App{}, err
	}
	ctx = uc.d.WithTenant(ctx, in.TenantID)
	c := change{actor: in.Actor, action: domain.ActionTenantAdminApp, targetType: domain.TargetApp}
	app, err = addM2MApp(ctx, uc.d, in.TenantID, in.Name, admin.Scopes)
	c.targetID = app.AppID
	return app, uc.d.finishOnTenant(ctx, in.TenantID, c, err, nil)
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
