package command

import (
	"context"
	"fmt"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// Provisioning steps Kagi reports to Hashira: schema is the registry entry and the organization, keys are the
// console and the admin app, which hold the tenant's client credentials.
const (
	StepSchema = "schema"
	StepKeys   = "keys"
)

type StepError struct {
	Step string
	Err  error
}

func (e *StepError) Error() string { return fmt.Sprintf("%s: %v", e.Step, e.Err) }

func (e *StepError) Unwrap() error { return e.Err }

type ProvisionTenant struct{ d Deps }

func NewProvisionTenant(d Deps) *ProvisionTenant { return &ProvisionTenant{d: d} }

// Execute makes the tenant usable in the identity provider: its organization, its console and its admin app. It is
// idempotent, as Hashira resends a request until it gets a reply, and it answers the steps done.
func (uc *ProvisionTenant) Execute(ctx context.Context, tenantID ids.UUID) (steps []string, err error) {
	ctx, span := startSpan(ctx, "provision_tenant")
	defer func() { endSpan(span, err) }()

	ctx = uc.d.WithTenant(ctx, tenantID)
	tenant, err := uc.ensureRegistered(ctx, tenantID)
	if err == nil {
		err = uc.d.Casdoor.EnsureOrganization(ctx, domain.Organization{
			TenantID: tenantID, DisplayName: tenantID.String(), MinPasswordLength: uc.d.Settings.MinPasswordLength, MFARequired: true,
			Enabled: tenant.Status == domain.StatusActive,
		})
	}
	if err != nil {
		return nil, &StepError{Step: StepSchema, Err: err}
	}
	steps = append(steps, StepSchema)
	if err = uc.ensureApps(ctx, tenant); err != nil {
		return steps, &StepError{Step: StepKeys, Err: err}
	}
	if err = uc.markProvisioned(ctx, tenantID); err != nil {
		return steps, &StepError{Step: StepKeys, Err: err}
	}
	return append(steps, StepKeys), nil
}

func (uc *ProvisionTenant) ensureRegistered(ctx context.Context, tenantID ids.UUID) (domain.Tenant, error) {
	var tenant domain.Tenant
	err := uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		var err error
		tenant, err = uc.d.Tenants.LockTenant(ctx, tenantID)
		if errs.HasCode(err, errs.NotFound) {
			tenant = domain.Tenant{ID: tenantID, Status: domain.StatusActive}
			return uc.d.Tenants.SaveTenant(ctx, tenant)
		}
		return err
	})
	return tenant, err
}

// ensureApps creates what is missing; an app that exists keeps its secret. A tenant suspended before it was
// provisioned gets its apps disabled.
func (uc *ProvisionTenant) ensureApps(ctx context.Context, tenant domain.Tenant) error {
	enabled := tenant.Status == domain.StatusActive
	secret, err := uc.d.generateSecret()
	if err != nil {
		return err
	}
	console := domain.BuildConsoleApp(tenant.ID, secret, uc.d.Settings.ConsoleRedirectURIs, uc.d.Settings.Lockout)
	console.Enabled = enabled
	if err = uc.ensureApp(ctx, console); err != nil {
		return err
	}
	if secret, err = uc.d.generateSecret(); err != nil {
		return err
	}
	admin, _ := uc.d.Catalog.FindProfile(domain.ProfileTenantAdmin)
	scopes := admin.Scopes
	if tenant.ID == uc.d.Settings.PlatformTenantID {
		operator, _ := uc.d.Catalog.FindProfile(domain.ProfilePlatformOperator)
		scopes = append(slices.Clone(scopes), operator.Scopes...)
		if uc.d.Settings.PlatformAdminSecret != "" {
			secret = uc.d.Settings.PlatformAdminSecret
		}
	}
	app := domain.BuildM2MApp(tenant.ID, domain.AdminAppID, "Tenant admin", secret, scopes)
	app.Enabled = enabled
	return uc.ensureApp(ctx, app)
}

func (uc *ProvisionTenant) ensureApp(ctx context.Context, app domain.App) error {
	_, err := uc.d.Casdoor.FindApp(ctx, app.TenantID, app.AppID)
	if errs.HasCode(err, errs.NotFound) {
		app.CreatedAt = uc.d.Clock.Now()
		err = uc.d.Casdoor.AddApp(ctx, app)
		if errs.HasCode(err, errs.Conflict) {
			return nil
		}
	}
	return err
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
		c := change{actor: domain.BuildSystemActor(domain.SubjectHashira, domain.ChannelEvent), action: domain.ActionTenantProvisioned, targetType: domain.TargetTenant, targetID: tenantID.String()}
		return uc.d.recordAudit(ctx, c, domain.ResultSuccess, "")
	})
}

type ChangeTenantStatusInput struct {
	TenantID ids.UUID
	Status   domain.Status
	Version  int64
}

type ChangeTenantStatus struct{ d Deps }

func NewChangeTenantStatus(d Deps) *ChangeTenantStatus { return &ChangeTenantStatus{d: d} }

// Execute applies a Hashira status change. Suspending disables the organization, the console and the apps in the
// identity provider
// and revokes every token of the tenant; reactivating enables them again. An event older than the status Kagi has
// is ignored. The identity provider changes first, so a failure leaves the registry behind and the redelivered
// event applies it again.
func (uc *ChangeTenantStatus) Execute(ctx context.Context, in ChangeTenantStatusInput) (err error) {
	ctx, span := startSpan(ctx, "change_tenant_status")
	defer func() { endSpan(span, err) }()

	ctx = uc.d.WithTenant(ctx, in.TenantID)
	tenant, err := uc.d.Tenants.GetTenant(ctx, in.TenantID)
	if errs.HasCode(err, errs.NotFound) {
		tenant, err = domain.Tenant{ID: in.TenantID, Status: domain.StatusActive}, nil
	}
	if err != nil {
		return err
	}
	if _, changed := tenant.ApplyStatus(in.Status, in.Version); !changed {
		return nil
	}
	if tenant.IsProvisioned() {
		enabled := in.Status == domain.StatusActive
		if err = uc.d.Casdoor.SetOrganizationEnabled(ctx, in.TenantID, enabled); err != nil {
			return err
		}
		if err = uc.setAppsEnabled(ctx, in.TenantID, enabled); err != nil {
			return err
		}
	}
	return uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		return uc.saveStatus(ctx, in)
	})
}

func (uc *ChangeTenantStatus) setAppsEnabled(ctx context.Context, tenantID ids.UUID, enabled bool) error {
	apps, err := uc.d.Casdoor.ListApps(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, app := range apps {
		if app.Enabled == enabled {
			continue
		}
		app.Enabled = enabled
		if err = uc.d.Casdoor.UpdateApp(ctx, app); err != nil {
			return err
		}
	}
	return nil
}

func (uc *ChangeTenantStatus) saveStatus(ctx context.Context, in ChangeTenantStatusInput) error {
	tenant, err := uc.d.Tenants.LockTenant(ctx, in.TenantID)
	if errs.HasCode(err, errs.NotFound) {
		tenant, err = domain.Tenant{ID: in.TenantID, Status: domain.StatusActive}, nil
	}
	if err != nil {
		return err
	}
	tenant, changed := tenant.ApplyStatus(in.Status, in.Version)
	if !changed {
		return nil
	}
	if err = uc.d.Tenants.SaveTenant(ctx, tenant); err != nil {
		return err
	}
	action := domain.ActionTenantReactivated
	if in.Status == domain.StatusSuspended {
		action = domain.ActionTenantSuspended
		if err = uc.d.recordRevocation(ctx, in.TenantID, "", ""); err != nil {
			return err
		}
	}
	c := change{actor: domain.BuildSystemActor(domain.SubjectHashira, domain.ChannelEvent), action: action, targetType: domain.TargetTenant, targetID: in.TenantID.String()}
	return uc.d.recordAudit(ctx, c, domain.ResultSuccess, "")
}

const reconcilePageSize = 100

type ReconcileProfiles struct{ d Deps }

func NewReconcileProfiles(d Deps) *ReconcileProfiles { return &ReconcileProfiles{d: d} }

// Execute recomputes the effective scopes of every user of every provisioned tenant from the catalog this binary
// carries, so a profile changed in the catalog reaches the users that have it (KUM-94). It answers how many users
// changed. A tenant that fails is logged and skipped; the next start tries again.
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
	users, err := uc.d.Casdoor.ListUsers(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, user := range users {
		effective := uc.d.Catalog.ComputeEffectiveScopes(user.Profiles, user.Scopes)
		if slices.Equal(effective, user.EffectiveScopes) {
			continue
		}
		user.EffectiveScopes = effective
		c := change{actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), action: domain.ActionUserScopesRecompute, targetType: domain.TargetUser, targetID: user.ID.String()}
		if err = uc.d.finish(ctx, c, uc.d.Casdoor.UpdateUserAccess(ctx, user), nil); err != nil {
			return updated, err
		}
		updated++
	}
	return updated, nil
}
