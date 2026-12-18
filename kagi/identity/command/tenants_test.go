package command_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func provision(t *testing.T, env identitytest.Env, tenantID ids.UUID) {
	t.Helper()
	if err := command.NewProvisionTenant(env.Deps).Execute(context.Background(), tenantID); err != nil {
		t.Fatal(err)
	}
}

func platformCtx() context.Context {
	return identitytest.WithTenant(context.Background(), identitytest.PlatformID)
}

var kanri = domain.Actor{Subject: "kanri-subject", ClientID: "platform.kanri", Channel: domain.ChannelAPI, IP: "10.0.0.2"}

func applyState(env identitytest.Env, status domain.Status, version int64, products ...string) (domain.Tenant, error) {
	return command.NewApplyTenantState(env.Deps).Execute(platformCtx(), command.ApplyTenantStateInput{
		Actor: kanri, TenantID: identitytest.TenantID, Status: status, Products: products, Version: version,
	})
}

func mustApplyState(t *testing.T, env identitytest.Env, status domain.Status, version int64, products ...string) domain.Tenant {
	t.Helper()
	tenant, err := applyState(env, status, version, products...)
	if err != nil {
		t.Fatal(err)
	}
	return tenant
}

func checkEnabled(t *testing.T, env identitytest.Env, enabled bool) {
	t.Helper()
	if env.Casdoor.Orgs[identitytest.TenantID].Enabled != enabled {
		t.Fatalf("organization enabled = %v, want %v", !enabled, enabled)
	}
	for _, app := range env.Casdoor.Apps {
		if app.TenantID == identitytest.TenantID && app.Enabled != enabled {
			t.Fatalf("app %s enabled = %v, want %v", app.AppID, app.Enabled, enabled)
		}
	}
}

func TestProvisionTenantIsIdempotent(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	provision(t, env, identitytest.TenantID)

	org := env.Casdoor.Orgs[identitytest.TenantID]
	if !org.MFARequired || org.MinPasswordLength != 12 {
		t.Fatalf("org = %+v", org)
	}
	console := env.Casdoor.Apps[domain.BuildConsoleAppName(identitytest.TenantID)]
	if console.Kind != domain.AppKindConsole || !console.Enabled || console.Lockout.MaxFailedSignins != 5 || len(console.RedirectURIs) != 1 {
		t.Fatalf("console = %+v", console)
	}
	adminApp := env.Casdoor.Apps[domain.BuildAppName(identitytest.TenantID, domain.AdminAppID)]
	if adminApp.Kind != domain.AppKindM2M || !slices.Contains(adminApp.Scopes, "kagi:users:write") {
		t.Fatalf("admin app = %+v", adminApp)
	}
	tenant := env.Store.Tenants[identitytest.TenantID]
	if !tenant.IsUsable() {
		t.Fatalf("tenant = %+v", tenant)
	}
	if got := env.Store.ListActions(); !slices.Equal(got, []string{"tenant.provisioned:success"}) {
		t.Fatalf("provisioning is audited once: %v", got)
	}
	if actor := env.Store.Audit[0].Actor; actor.Subject != domain.SubjectKagi || actor.Channel != domain.ChannelWorker {
		t.Fatalf("actor = %+v", actor)
	}
}

func TestProvisionTenantRetriesAfterAFailure(t *testing.T) {
	env := newEnv()
	env.Casdoor.Fail("AddApp", errors.New("casdoor down"))
	if err := command.NewProvisionTenant(env.Deps).Execute(context.Background(), identitytest.TenantID); err == nil {
		t.Fatal("want the identity provider error")
	}
	if env.Store.Tenants[identitytest.TenantID].IsProvisioned() {
		t.Fatal("a failed run must not mark the tenant provisioned")
	}
	provision(t, env, identitytest.TenantID)
}

func TestApplyTenantStateCreatesTheTenantDisabledUntilActive(t *testing.T) {
	env := newEnv()
	tenant := mustApplyState(t, env, domain.StatusProvisioning, 1, "nagare", "kura")

	if tenant.Version != 1 || !slices.Equal(tenant.Products, []string{"kura", "nagare"}) || tenant.IsUsable() {
		t.Fatalf("tenant = %+v", tenant)
	}
	if stored := env.Store.Tenants[identitytest.TenantID]; !stored.IsProvisioned() || stored.Status != domain.StatusProvisioning {
		t.Fatalf("stored = %+v", stored)
	}
	if _, ok := env.Casdoor.Apps[domain.BuildAppName(identitytest.TenantID, domain.AdminAppID)]; !ok {
		t.Fatal("admin app not created")
	}
	checkEnabled(t, env, false)

	mustApplyState(t, env, domain.StatusActive, 2, "kura", "nagare")
	checkEnabled(t, env, true)
	if !env.Store.Tenants[identitytest.TenantID].IsUsable() || len(env.Store.Revocations) != 0 {
		t.Fatalf("tenant = %+v, revocations = %v", env.Store.Tenants[identitytest.TenantID], env.Store.Revocations)
	}
	want := []string{"tenant.provisioned:success", "tenant.products_updated:success", "tenant.activated:success"}
	if got := env.Store.ListActions(); !slices.Equal(got, want) {
		t.Fatalf("audit = %v", got)
	}
	for _, entry := range env.Store.Audit {
		if entry.TenantID != identitytest.TenantID || entry.Actor != kanri {
			t.Fatalf("the caller audits on the target tenant: %+v", entry)
		}
	}
}

func TestApplyTenantStateRevokesWhenTheTenantLeavesActive(t *testing.T) {
	env := newEnv()
	mustApplyState(t, env, domain.StatusActive, 1)
	mustApplyState(t, env, domain.StatusSuspended, 2)

	checkEnabled(t, env, false)
	if len(env.Store.Revocations) != 1 || env.Store.Revocations[0].Subject != "" || env.Store.Revocations[0].ClientID != "" {
		t.Fatalf("want one tenant-wide revocation: %+v", env.Store.Revocations)
	}
	mustApplyState(t, env, domain.StatusClosed, 3)
	if len(env.Store.Revocations) != 1 {
		t.Fatalf("a tenant already inactive has no token to revoke: %+v", env.Store.Revocations)
	}
	mustApplyState(t, env, domain.StatusActive, 4)
	checkEnabled(t, env, true)
	want := []string{"tenant.provisioned:success", "tenant.activated:success", "tenant.suspended:success", "tenant.closed:success", "tenant.activated:success"}
	if got := env.Store.ListActions(); !slices.Equal(got, want) {
		t.Fatalf("audit = %v", got)
	}
}

func TestApplyTenantStateIsIdempotentByVersion(t *testing.T) {
	env := newEnv()
	mustApplyState(t, env, domain.StatusActive, 2, "kura")
	calls, audited := len(env.Casdoor.Calls), len(env.Store.Audit)

	tenant := mustApplyState(t, env, domain.StatusSuspended, 2)
	if tenant.Status != domain.StatusActive || !slices.Equal(tenant.Products, []string{"kura"}) {
		t.Fatalf("the applied version changes nothing: %+v", tenant)
	}
	_, err := applyState(env, domain.StatusSuspended, 1)
	var stale *domain.StaleVersionError
	if !errors.As(err, &stale) || stale.AppliedVersion != 2 || !errs.HasCode(err, domain.ErrTenantVersionBehind) {
		t.Fatalf("older version: %v", err)
	}
	if len(env.Casdoor.Calls) != calls || len(env.Store.Audit) != audited || env.Store.Tenants[identitytest.TenantID].Status != domain.StatusActive {
		t.Fatalf("calls = %v, audit = %v", env.Casdoor.Calls[calls:], env.Store.ListActions())
	}
}

func TestApplyTenantStateOnlyFromThePlatformToAnotherTenant(t *testing.T) {
	env := newEnv()
	uc := command.NewApplyTenantState(env.Deps)
	in := command.ApplyTenantStateInput{Actor: kanri, TenantID: identitytest.TenantID, Status: domain.StatusActive, Version: 1}
	if _, err := uc.Execute(tenantCtx(), in); !errs.HasCode(err, errs.InsufficientScope) {
		t.Fatalf("from a tenant: %v", err)
	}
	in.TenantID = identitytest.PlatformID
	if _, err := uc.Execute(platformCtx(), in); !errs.HasCode(err, errs.Conflict) {
		t.Fatalf("to the platform tenant: %v", err)
	}
	if len(env.Casdoor.Calls) != 0 || len(env.Store.Tenants) != 0 {
		t.Fatalf("calls = %v, tenants = %v", env.Casdoor.Calls, env.Store.Tenants)
	}
}

func TestApplyTenantStateLeavesTheRegistryBehindWhenTheIdentityProviderFails(t *testing.T) {
	env := newEnv()
	mustApplyState(t, env, domain.StatusActive, 1)
	env.Casdoor.Fail("UpdateApp", errors.New("casdoor down"))
	if _, err := applyState(env, domain.StatusSuspended, 2); err == nil {
		t.Fatal("want the error, so the Kanri retries")
	}
	if tenant := env.Store.Tenants[identitytest.TenantID]; tenant.Status != domain.StatusActive || tenant.Version != 1 || len(env.Store.Revocations) != 0 {
		t.Fatalf("the registry must stay behind: %+v", tenant)
	}
	mustApplyState(t, env, domain.StatusSuspended, 2)
	checkEnabled(t, env, false)
}

func TestReconcileProfilesUpdatesOnlyStaleUsers(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	current := createUser(t, env)
	stale := ids.NewV7()
	env.Casdoor.Users[stale] = domain.User{ID: stale, TenantID: identitytest.TenantID, Username: "old", Profiles: []string{domain.ProfileTenantAdmin}, EffectiveScopes: []string{"kagi:roles:read"}}

	updated, err := command.NewReconcileProfiles(env.Deps).Execute(context.Background())
	if err != nil || updated != 1 {
		t.Fatalf("updated = %d, %v", updated, err)
	}
	profile, _ := env.Deps.Catalog.FindProfile(domain.ProfileTenantAdmin)
	if !slices.Equal(env.Casdoor.Users[stale].EffectiveScopes, profile.Scopes) {
		t.Fatalf("stale user = %v", env.Casdoor.Users[stale].EffectiveScopes)
	}
	if got := env.Casdoor.Users[current.ID].EffectiveScopes; !slices.Equal(got, current.EffectiveScopes) {
		t.Fatalf("current user changed: %v", got)
	}
	last := env.Store.Audit[len(env.Store.Audit)-1]
	if last.Action != domain.ActionUserScopesRecompute || last.Actor.Channel != domain.ChannelWorker {
		t.Fatalf("audit = %+v", last)
	}
}

func TestReconcileProfilesSkipsAFailingTenant(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	env.Casdoor.Fail("ListUsers", errors.New("casdoor down"))
	if _, err := command.NewReconcileProfiles(env.Deps).Execute(context.Background()); err != nil {
		t.Fatalf("a tenant failure is logged, not returned: %v", err)
	}
}

func TestPlatformAdminAppTakesTheSecretFromTheSettings(t *testing.T) {
	env := newEnv()
	env.Deps.Settings.PlatformAdminSecret = "from-the-environment"
	provision(t, env, identitytest.PlatformID)
	provision(t, env, identitytest.TenantID)

	platformAdmin := env.Casdoor.Apps[domain.BuildAppName(identitytest.PlatformID, domain.AdminAppID)]
	tenantAdmin := env.Casdoor.Apps[domain.BuildAppName(identitytest.TenantID, domain.AdminAppID)]
	if platformAdmin.ClientSecret != "from-the-environment" {
		t.Fatalf("platform admin secret = %q", platformAdmin.ClientSecret)
	}
	if tenantAdmin.ClientSecret == "from-the-environment" {
		t.Fatal("another tenant's admin app got the platform secret")
	}
	if !slices.Contains(platformAdmin.Scopes, "kagi:tenants:write") || slices.Contains(tenantAdmin.Scopes, "kagi:tenants:write") {
		t.Fatalf("platform admin scopes = %v, tenant admin scopes = %v", platformAdmin.Scopes, tenantAdmin.Scopes)
	}
}

// TestReconcileProfilesMigratesTheRenamedScopesOnce follows ADR 32 section 2.6: who held a renamed or split scope
// gets every scope it became, once per tenant; a scope taken away later does not come back at the next start.
func TestReconcileProfilesMigratesTheRenamedScopesOnce(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	userID := ids.NewV7()
	env.Casdoor.Users[userID] = domain.User{ID: userID, TenantID: identitytest.TenantID, Username: "ops", Scopes: []string{"kura:balances:write", "kura:transactions:write"}}
	app := domain.BuildM2MApp(identitytest.TenantID, ids.NewV7().String(), "erp", "s", []string{"kagi:users:write", "kura:balances:write"})
	env.Casdoor.Apps[app.Name()] = app

	if _, err := command.NewReconcileProfiles(env.Deps).Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	user := env.Casdoor.Users[userID]
	if want := []string{"kura:limits:write", "kura:transactions:reverse", "kura:transactions:write"}; !slices.Equal(user.Scopes, want) || !slices.Equal(user.EffectiveScopes, want) {
		t.Fatalf("user = %v / %v", user.Scopes, user.EffectiveScopes)
	}
	if got := env.Casdoor.Apps[app.Name()].Scopes; !slices.Equal(got, []string{"kagi:users:status", "kagi:users:write", "kura:limits:write"}) {
		t.Fatalf("app = %v", got)
	}
	if env.Casdoor.ScopesVersions[identitytest.TenantID] != env.Deps.Catalog.Version() {
		t.Fatalf("version = %d", env.Casdoor.ScopesVersions[identitytest.TenantID])
	}
	if !slices.ContainsFunc(env.Store.Audit, func(e domain.AuditEntry) bool { return e.Action == domain.ActionAppScopesRecompute }) {
		t.Fatal("app migration not audited")
	}

	user.Scopes, user.EffectiveScopes = []string{"kura:transactions:write"}, []string{"kura:transactions:write"}
	env.Casdoor.Users[userID] = user
	if _, err := command.NewReconcileProfiles(env.Deps).Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := env.Casdoor.Users[userID].Scopes; !slices.Equal(got, []string{"kura:transactions:write"}) {
		t.Fatalf("migrated twice: %v", got)
	}
}
