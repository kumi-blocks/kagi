package command

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type ConnectionInput struct {
	Actor domain.Actor
	// Service is the name of the service of Kumi, as kura.
	Service string
}

type CreateConnection struct{ d Deps }

func NewCreateConnection(d Deps) *CreateConnection { return &CreateConnection{d: d} }

// Execute lets the service act in the tenant of ctx, by its own key and with only the scopes the contracts give a
// connection (ADR 43 section 7). A connection that is already so stays as it is.
func (uc *CreateConnection) Execute(ctx context.Context, in ConnectionInput) (connection domain.Connection, err error) {
	ctx, span := startSpan(ctx, "create_connection")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionConnectionCreated, targetType: domain.TargetApp, targetID: domain.BuildConnectionAppID(in.Service)}
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.Connection{}, err
	}
	service, next, err := uc.build(ctx, tenantID, in)
	if err != nil {
		return domain.Connection{}, uc.d.finish(ctx, c, err, nil)
	}
	c.details = map[string]any{"scopes": next.Scopes}
	current, err := uc.d.Directory.FindApp(ctx, tenantID, next.AppID)
	switch {
	case errs.HasCode(err, errs.NotFound):
		if next.ClientSecret, err = uc.d.generateSecret(); err == nil {
			next.CreatedAt = uc.d.Clock.Now()
			err = uc.d.Directory.AddApp(ctx, next)
		}
	case err == nil && current.IsSameService(next):
		return domain.BuildConnection(service, current), nil
	case err == nil:
		c.action, next.CreatedAt = domain.ActionConnectionUpdated, current.CreatedAt
		err = uc.d.Directory.UpdateApp(ctx, next)
	}
	return domain.BuildConnection(service, next), uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		return uc.d.publishAppName(ctx, next)
	})
}

// build refuses a service the installation does not connect, a product the tenant did not contract and a person who could
// not give the same scopes to an app.
func (uc *CreateConnection) build(ctx context.Context, tenantID ids.UUID, in ConnectionInput) (domain.Service, domain.App, error) {
	service, known := domain.FindService(in.Service)
	jwksURI, configured := uc.d.Settings.Services[in.Service]
	scopes := uc.d.Catalog.ListConnectionScopes(in.Service)
	if !known || !configured || len(scopes) == 0 {
		return domain.Service{}, domain.App{}, errs.Newf(errs.NotFound, "the installation has no connection for %s", in.Service)
	}
	tenant, err := uc.d.Tenants.GetTenant(ctx, tenantID)
	if err == nil {
		err = uc.d.Catalog.CheckContracted(scopes, tenant)
	}
	if err == nil {
		err = uc.d.checkHeld(ctx, tenantID, in.Actor, scopes)
	}
	return service, domain.BuildConnectionApp(tenantID, service, jwksURI, scopes), err
}

type DeleteConnection struct{ d Deps }

func NewDeleteConnection(d Deps) *DeleteConnection { return &DeleteConnection{d: d} }

// Execute takes the service out of the tenant and ends the token it is using. It revokes also when the connection is
// already gone, so whoever repeats a call that failed half way ends the token too.
func (uc *DeleteConnection) Execute(ctx context.Context, in ConnectionInput) (err error) {
	ctx, span := startSpan(ctx, "delete_connection")
	defer func() { endSpan(span, err) }()

	appID := domain.BuildConnectionAppID(in.Service)
	c := change{actor: in.Actor, action: domain.ActionConnectionDeleted, targetType: domain.TargetApp, targetID: appID}
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return err
	}
	service, known := domain.FindService(in.Service)
	if !known {
		return uc.d.finish(ctx, c, errs.Newf(errs.NotFound, "the installation has no connection for %s", in.Service), nil)
	}
	err = uc.d.Directory.DeleteApp(ctx, tenantID, appID)
	c.details = map[string]any{"existed": err == nil}
	if errs.HasCode(err, errs.NotFound) {
		err = nil
	}
	return uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		return uc.d.recordRevocation(ctx, tenantID, "", domain.BuildConnectionApp(tenantID, service, "", nil).ClientID())
	})
}

type ReconcileConnections struct{ d Deps }

func NewReconcileConnections(d Deps) *ReconcileConnections { return &ReconcileConnections{d: d} }

// Execute makes the connections of every provisioned tenant follow the services of the installation: the address of
// their keys, and disabled while the service is out of the configuration. It creates none and widens none, which only a
// person of the tenant does. It answers how many changed. A tenant that fails is logged and skipped; the next start
// tries again.
func (uc *ReconcileConnections) Execute(ctx context.Context) (updated int, err error) {
	ctx, span := startSpan(ctx, "reconcile_connections")
	defer func() { endSpan(span, err) }()

	platform := uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
	after := ids.Nil
	for {
		tenants, err := uc.d.Tenants.ListProvisionedTenants(platform, after, reconcilePageSize)
		if err != nil {
			return updated, err
		}
		for _, tenant := range tenants {
			n, err := uc.reconcileTenant(uc.d.WithTenant(ctx, tenant.ID), tenant)
			updated += n
			if err != nil {
				uc.d.Logger.WarnContext(ctx, "connection reconciliation failed", "tenant_id", tenant.ID.String(), "error", err)
			}
		}
		if len(tenants) < reconcilePageSize {
			return updated, nil
		}
		after = tenants[len(tenants)-1].ID
	}
}

func (uc *ReconcileConnections) reconcileTenant(ctx context.Context, tenant domain.Tenant) (int, error) {
	apps, err := uc.d.Directory.ListApps(ctx, tenant.ID)
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, app := range apps {
		if app.Kind != domain.AppKindConnection {
			continue
		}
		next := uc.follow(tenant, app)
		if app.IsSameService(next) {
			continue
		}
		if err = uc.save(ctx, app, next); err != nil {
			return updated, err
		}
		updated++
	}
	return updated, nil
}

// follow keeps the address of the keys of a service that left the configuration, as the connection is disabled anyway.
func (uc *ReconcileConnections) follow(tenant domain.Tenant, app domain.App) domain.App {
	next := app
	next.Scopes = uc.d.Catalog.MigrateConnection(app.Scopes, app.Service)
	next.Enabled = tenant.IsActive() && uc.d.mayEnable(next)
	if jwksURI, ok := uc.d.Settings.Services[app.Service]; ok {
		next.ClientJWKSURI = jwksURI
	}
	return next
}

// save ends the tokens of the connection when what proves the service changed, it lost a scope or it stopped.
func (uc *ReconcileConnections) save(ctx context.Context, current, next domain.App) error {
	c := change{
		actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), action: domain.ActionConnectionUpdated, targetType: domain.TargetApp, targetID: next.AppID,
		details: map[string]any{"enabled": next.Enabled, "scopes": next.Scopes},
	}
	revoke := current.ClientJWKSURI != next.ClientJWKSURI || len(next.Scopes) < len(current.Scopes) || !next.Enabled
	return uc.d.finish(ctx, c, uc.d.Directory.UpdateApp(ctx, next), func(ctx context.Context) error {
		if !revoke {
			return nil
		}
		return uc.d.recordRevocation(ctx, next.TenantID, "", next.ClientID())
	})
}

// mayEnable keeps a connection off while the installation lacks its service or the contracts give it no scope. Every
// other app of an active tenant is on.
func (d Deps) mayEnable(app domain.App) bool {
	if app.Kind != domain.AppKindConnection {
		return true
	}
	_, configured := d.Settings.Services[app.Service]
	return configured && len(app.Scopes) > 0
}
