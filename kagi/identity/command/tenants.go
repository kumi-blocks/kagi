package command

import (
	"context"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const scopeTenantsWrite = "kagi:tenants:write"

type ProvisionTenant struct{ d Deps }

func NewProvisionTenant(d Deps) *ProvisionTenant { return &ProvisionTenant{d: d} }

// Execute makes a tenant Kagi serves without the Kanri, the platform tenant, usable in the identity provider: its
// organization, its console, its admin app and, with KanriSecret, the Kanri's app. It is idempotent, as it runs at
// every start.
func (uc *ProvisionTenant) Execute(ctx context.Context, tenantID ids.UUID) (err error) {
	ctx, span := startSpan(ctx, "provision_tenant")
	defer func() { endSpan(span, err) }()

	ctx = uc.d.WithTenant(ctx, tenantID)
	tenant, err := uc.ensureRegistered(ctx, tenantID)
	if err != nil {
		return err
	}
	if err = uc.d.ensureIdentity(ctx, tenant); err != nil {
		return err
	}
	return uc.markProvisioned(ctx, tenantID)
}

func (uc *ProvisionTenant) ensureRegistered(ctx context.Context, tenantID ids.UUID) (domain.Tenant, error) {
	var tenant domain.Tenant
	err := uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		var err error
		tenant, err = uc.d.Tenants.LockTenant(ctx, tenantID)
		if errs.HasCode(err, errs.NotFound) {
			tenant = domain.Tenant{ID: tenantID, Status: domain.StatusActive, Products: []string{}}
			return uc.d.Tenants.SaveTenant(ctx, tenant)
		}
		return err
	})
	return tenant, err
}

func (uc *ProvisionTenant) markProvisioned(ctx context.Context, tenantID ids.UUID) error {
	return uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		tenant, err := uc.d.Tenants.LockTenant(ctx, tenantID)
		if err != nil || tenant.IsProvisioned() {
			return err
		}
		now := uc.d.Clock.Now()
		tenant.ProvisionedAt = &now
		if err = uc.d.Tenants.SaveTenant(ctx, tenant); err != nil {
			return err
		}
		c := change{actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), action: domain.ActionTenantProvisioned, targetType: domain.TargetTenant, targetID: tenantID.String()}
		return uc.d.recordAudit(ctx, c, domain.ResultSuccess, "")
	})
}

// ensureIdentity creates what is missing of the tenant in the identity provider and enables the organization only
// when the tenant is active. An app that exists keeps its secret; a new one is enabled with the organization.
func (d Deps) ensureIdentity(ctx context.Context, tenant domain.Tenant) error {
	err := d.Directory.EnsureOrganization(ctx, domain.Organization{
		TenantID: tenant.ID, DisplayName: tenant.ID.String(), MinPasswordLength: d.Settings.MinPasswordLength, MFARequired: true,
		MFALocked: d.isPlatform(tenant.ID),
		Enabled:   tenant.IsActive(),
	})
	if err != nil {
		return err
	}
	return d.ensureApps(ctx, tenant)
}

func (d Deps) ensureApps(ctx context.Context, tenant domain.Tenant) error {
	secret, err := d.generateSecret()
	if err != nil {
		return err
	}
	console := domain.BuildConsoleApp(tenant.ID, secret, d.Settings.ConsoleRedirectURIs, d.Settings.Lockout)
	console.ClientJWKSURI = d.Settings.ConsoleJWKSURI
	console.Enabled = tenant.IsActive()
	if err = d.ensureApp(ctx, console); err != nil {
		return err
	}
	if _, err = d.updateConsole(ctx, tenant.ID); err != nil {
		return err
	}
	if secret, err = d.generateSecret(); err != nil {
		return err
	}
	admin, _ := d.Catalog.FindProfile(domain.ProfileTenantAdmin)
	scopes := admin.Scopes
	if tenant.ID == d.Settings.PlatformTenantID {
		operator, _ := d.Catalog.FindProfile(domain.ProfilePlatformOperator)
		scopes = append(slices.Clone(scopes), operator.Scopes...)
		if d.Settings.PlatformAdminSecret != "" {
			secret = d.Settings.PlatformAdminSecret
		}
	}
	app := domain.BuildM2MApp(tenant.ID, domain.AdminAppID, "Tenant admin", secret, scopes)
	app.Enabled = tenant.IsActive()
	if err = d.ensureApp(ctx, app); err != nil || !d.isPlatform(tenant.ID) || d.Settings.KanriSecret == "" {
		return err
	}
	return d.ensureApp(ctx, domain.BuildM2MApp(tenant.ID, domain.KanriAppID, "Kanri", d.Settings.KanriSecret, []string{scopeTenantsWrite}))
}

func (d Deps) ensureApp(ctx context.Context, app domain.App) error {
	_, err := d.Directory.FindApp(ctx, app.TenantID, app.AppID)
	if errs.HasCode(err, errs.NotFound) {
		app.CreatedAt = d.Clock.Now()
		err = d.Directory.AddApp(ctx, app)
		if errs.HasCode(err, errs.Conflict) {
			return nil
		}
	}
	return err
}

// updateConsole gives the tenant's existing console what provisioning gives a new one (ADR 27, ADR 29): the name
// claim and, with the console's keys configured, private_key_jwt by them and a new secret nobody is told. It answers
// whether the console changed.
func (d Deps) updateConsole(ctx context.Context, tenantID ids.UUID) (bool, error) {
	console, err := d.Directory.FindApp(ctx, tenantID, domain.ConsoleAppID)
	if err != nil {
		return false, err
	}
	next, trustChanged, changed := console.ApplyConsoleSettings(d.Settings.ConsoleJWKSURI)
	if !changed {
		return false, nil
	}
	if trustChanged {
		if next.ClientSecret, err = d.generateSecret(); err != nil {
			return false, err
		}
	}
	c := change{actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), action: domain.ActionConsoleUpdated, targetType: domain.TargetApp, targetID: console.AppID}
	return true, d.finish(ctx, c, d.Directory.UpdateApp(ctx, next), nil)
}

func (d Deps) setAppsEnabled(ctx context.Context, tenantID ids.UUID, enabled bool) error {
	apps, err := d.Directory.ListApps(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, app := range apps {
		if app.Enabled == enabled {
			continue
		}
		app.Enabled = enabled
		if err = d.Directory.UpdateApp(ctx, app); err != nil {
			return err
		}
	}
	return nil
}

type ApplyTenantStateInput struct {
	Actor    domain.Actor
	TenantID ids.UUID
	Status   domain.Status
	Products []string
	Version  int64
}

type ApplyTenantState struct{ d Deps }

func NewApplyTenantState(d Deps) *ApplyTenantState { return &ApplyTenantState{d: d} }

// Execute applies the state of a tenant for the Kanri's app and nobody else (ADR 21 section 5): it creates the
// organization, the console and the admin app when missing, enables them when the tenant is active and disables them
// otherwise, revokes every token of the tenant when it leaves active and keeps the products. The version Kagi already
// applied changes nothing and an older one is a StaleVersionError. The identity provider changes first and the version is saved last, so a failure
// leaves the registry behind and the Kanri's retry applies it again.
func (uc *ApplyTenantState) Execute(ctx context.Context, in ApplyTenantStateInput) (tenant domain.Tenant, err error) {
	ctx, span := startSpan(ctx, "apply_tenant_state")
	defer func() { endSpan(span, err) }()

	if err = uc.checkCaller(ctx, in); err != nil {
		return domain.Tenant{}, err
	}
	ctx = uc.d.WithTenant(ctx, in.TenantID)
	current, err := uc.d.Tenants.GetTenant(ctx, in.TenantID)
	if errs.HasCode(err, errs.NotFound) {
		current, err = domain.Tenant{ID: in.TenantID, Status: domain.StatusProvisioning, Products: []string{}}, nil
	}
	if err != nil {
		return domain.Tenant{}, err
	}
	next, changed, err := current.ApplyState(in.Status, in.Products, in.Version)
	if err != nil || !changed {
		return current, err
	}
	if err = uc.d.ensureIdentity(ctx, next); err != nil {
		return domain.Tenant{}, err
	}
	if err = uc.d.setAppsEnabled(ctx, in.TenantID, next.IsActive()); err != nil {
		return domain.Tenant{}, err
	}
	err = uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		tenant, err = uc.saveState(ctx, in)
		return err
	})
	return tenant, err
}

// checkCaller audits in the platform's trail the refusal of a person or of another app of the platform: either would
// skip the Kanri's second factor, contract and audit.
func (uc *ApplyTenantState) checkCaller(ctx context.Context, in ApplyTenantStateInput) error {
	caller, err := readTenantID(ctx)
	if err != nil {
		return err
	}
	if caller != uc.d.Settings.PlatformTenantID {
		return errs.New(errs.InsufficientScope, "only the platform tenant applies the state of tenants")
	}
	if !uc.d.isKanri(in.Actor) {
		c := change{actor: in.Actor, action: statusActions[in.Status], targetType: domain.TargetTenant, targetID: in.TenantID.String()}
		return uc.d.finish(ctx, c, errs.New(errs.InsufficientScope, uc.explainRefusal()), nil)
	}
	if in.TenantID == uc.d.Settings.PlatformTenantID {
		return errs.New(errs.Conflict, "the platform tenant comes from Kagi's configuration, not from the Kanri")
	}
	return nil
}

func (uc *ApplyTenantState) explainRefusal() string {
	if uc.d.Settings.KanriSecret == "" {
		return "this installation has no Kanri: nobody applies the state of tenants without KAGI_KANRI_SECRET"
	}
	return "only the Kanri's app applies the state of tenants"
}

// saveState applies the state again under the row lock, as another replica may have applied a newer one meanwhile.
func (uc *ApplyTenantState) saveState(ctx context.Context, in ApplyTenantStateInput) (domain.Tenant, error) {
	current, err := uc.d.Tenants.LockTenant(ctx, in.TenantID)
	if errs.HasCode(err, errs.NotFound) {
		current, err = domain.Tenant{ID: in.TenantID, Status: domain.StatusProvisioning, Products: []string{}}, nil
	}
	if err != nil {
		return domain.Tenant{}, err
	}
	next, changed, err := current.ApplyState(in.Status, in.Products, in.Version)
	if err != nil || !changed {
		return current, err
	}
	now := uc.d.Clock.Now()
	if !next.IsProvisioned() {
		next.ProvisionedAt = &now
	}
	next = next.MarkClosedAt(current, now)
	if err = uc.d.Tenants.SaveTenant(ctx, next); err != nil {
		return domain.Tenant{}, err
	}
	if current.IsActive() && !next.IsActive() {
		if err = uc.d.recordRevocation(ctx, in.TenantID, "", ""); err != nil {
			return domain.Tenant{}, err
		}
	}
	// Only the tenant's trail: the Kanri already recorded the operator's act in both (ADR 41 section 7).
	for _, action := range listStateActions(current, next) {
		c := change{actor: in.Actor, action: action, targetType: domain.TargetTenant, targetID: in.TenantID.String()}
		if err = uc.d.recordAudit(ctx, c, domain.ResultSuccess, ""); err != nil {
			return domain.Tenant{}, err
		}
	}
	return next, nil
}

var statusActions = map[domain.Status]string{
	domain.StatusProvisioning: domain.ActionTenantDeactivated,
	domain.StatusActive:       domain.ActionTenantActivated,
	domain.StatusSuspended:    domain.ActionTenantSuspended,
	domain.StatusClosed:       domain.ActionTenantClosed,
}

// listStateActions are the audit actions of a change: the provisioning, the new status and the new products.
func listStateActions(current, next domain.Tenant) []string {
	var actions []string
	if !current.IsProvisioned() {
		actions = append(actions, domain.ActionTenantProvisioned)
	}
	if next.Status != current.Status {
		actions = append(actions, statusActions[next.Status])
	}
	if !slices.Equal(next.Products, current.Products) {
		actions = append(actions, domain.ActionTenantProducts)
	}
	return actions
}

const reconcilePageSize = 100

type ReconcileProfiles struct{ d Deps }

func NewReconcileProfiles(d Deps) *ReconcileProfiles { return &ReconcileProfiles{d: d} }

// Execute recomputes the effective scopes of every user of every provisioned tenant from the catalog this binary
// carries, so a profile changed in the catalog reaches the users that have it (KUM-94), and a customer tenant's user
// loses the platform-only scopes (ADR 26). It answers how many users changed. A tenant that fails is logged and
// skipped; the next start tries again.
func (uc *ReconcileProfiles) Execute(ctx context.Context) (updated int, err error) {
	ctx, span := startSpan(ctx, "reconcile_profiles")
	defer func() { endSpan(span, err) }()

	platform := uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
	after := ids.Nil
	for {
		tenants, err := uc.d.Tenants.ListProvisionedTenants(platform, after, reconcilePageSize)
		if err != nil {
			return updated, err
		}
		for _, tenant := range tenants {
			n, err := uc.reconcileTenant(uc.d.WithTenant(ctx, tenant.ID), tenant.ID)
			updated += n
			if err != nil {
				uc.d.Logger.WarnContext(ctx, "profile reconciliation failed", "tenant_id", tenant.ID.String(), "error", err)
			}
		}
		if len(tenants) < reconcilePageSize {
			return updated, nil
		}
		after = tenants[len(tenants)-1].ID
	}
}

func (uc *ReconcileProfiles) reconcileTenant(ctx context.Context, tenantID ids.UUID) (int, error) {
	set, err := uc.d.loadProfiles(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	users, err := uc.d.Directory.ListUsers(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, user := range users {
		effective := set.ComputeEffectiveScopes(user.Profiles, user.Scopes, uc.d.isPlatform(tenantID))
		if slices.Equal(effective, user.EffectiveScopes) {
			continue
		}
		user.EffectiveScopes = effective
		c := change{actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), action: domain.ActionUserScopesRecompute, targetType: domain.TargetUser, targetID: user.ID.String()}
		if err = uc.d.finish(ctx, c, uc.d.Directory.UpdateUserAccess(ctx, user), nil); err != nil {
			return updated, err
		}
		updated++
	}
	return updated, nil
}

type ReconcileConsoleApps struct{ d Deps }

func NewReconcileConsoleApps(d Deps) *ReconcileConsoleApps { return &ReconcileConsoleApps{d: d} }

// Execute gives the console of every provisioned tenant the name claim and the trust in the console's keys the
// installation configures now, which provisioning gives only to new consoles. It answers how many consoles changed.
// A tenant that fails is logged and skipped; the next start tries again.
func (uc *ReconcileConsoleApps) Execute(ctx context.Context) (updated int, err error) {
	ctx, span := startSpan(ctx, "reconcile_console_apps")
	defer func() { endSpan(span, err) }()

	platform := uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
	after := ids.Nil
	for {
		tenants, err := uc.d.Tenants.ListProvisionedTenants(platform, after, reconcilePageSize)
		if err != nil {
			return updated, err
		}
		for _, tenant := range tenants {
			changed, err := uc.d.updateConsole(uc.d.WithTenant(ctx, tenant.ID), tenant.ID)
			if changed && err == nil {
				updated++
			}
			if err != nil {
				uc.d.Logger.WarnContext(ctx, "console reconciliation failed", "tenant_id", tenant.ID.String(), "error", err)
			}
		}
		if len(tenants) < reconcilePageSize {
			return updated, nil
		}
		after = tenants[len(tenants)-1].ID
	}
}

type PurgeClosedTenants struct{ d Deps }

func NewPurgeClosedTenants(d Deps) *PurgeClosedTenants { return &PurgeClosedTenants{d: d} }

// Execute removes the logo files of every tenant closed longer than TenantPurgeAfter ago and marks it purged, audited
// in the tenant. Without a branding bucket it does nothing: the files, if any, wait for one. A tenant that fails is
// logged and tried again on the next run.
func (uc *PurgeClosedTenants) Execute(ctx context.Context) (err error) {
	ctx, span := startSpan(ctx, "purge_closed_tenants")
	defer func() { endSpan(span, err) }()

	if uc.d.Logos == nil {
		return nil
	}
	platform := uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
	tenants, err := uc.d.Tenants.ListPurgeableTenants(platform, uc.d.Clock.Now().Add(-uc.d.Settings.TenantPurgeAfter), reconcilePageSize)
	if err != nil {
		return err
	}
	for _, tenant := range tenants {
		if err := uc.purgeTenant(uc.d.WithTenant(ctx, tenant.ID), tenant.ID); err != nil {
			uc.d.Logger.WarnContext(ctx, "tenant purge failed", "tenant_id", tenant.ID.String(), "error", err)
		}
	}
	return nil
}

func (uc *PurgeClosedTenants) purgeTenant(ctx context.Context, tenantID ids.UUID) error {
	deleted, err := uc.d.Logos.DeleteTenantLogos(ctx, tenantID)
	if err != nil {
		return err
	}
	return uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		tenant, err := uc.d.Tenants.LockTenant(ctx, tenantID)
		if err != nil || !tenant.IsClosed() || tenant.PurgedAt != nil {
			return err
		}
		now := uc.d.Clock.Now()
		tenant.PurgedAt = &now
		if err = uc.d.Tenants.SaveTenant(ctx, tenant); err != nil {
			return err
		}
		c := change{
			actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), action: domain.ActionTenantPurged,
			targetType: domain.TargetTenant, targetID: tenantID.String(), details: map[string]any{"logos_deleted": deleted},
		}
		return uc.d.recordAudit(ctx, c, domain.ResultSuccess, "")
	})
}
