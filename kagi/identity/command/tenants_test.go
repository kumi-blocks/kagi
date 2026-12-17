package command_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func provision(t *testing.T, env identitytest.Env, tenantID ids.UUID) {
	t.Helper()
	steps, err := command.NewProvisionTenant(env.Deps).Execute(context.Background(), tenantID)
	if err != nil || !slices.Equal(steps, []string{command.StepSchema, command.StepKeys}) {
		t.Fatalf("steps = %v, %v", steps, err)
	}
}

func TestProvisionTenantIsIdempotent(t *testing.T) {
	env := identitytest.NewEnv()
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
	if env.Store.Audit[0].Actor.Subject != domain.SubjectHashira {
		t.Fatalf("actor = %+v", env.Store.Audit[0].Actor)
	}
}

func TestProvisionTenantReportsTheFailedStep(t *testing.T) {
	env := identitytest.NewEnv()
	env.Casdoor.Fail("EnsureOrganization", errors.New("casdoor down"))
	steps, err := command.NewProvisionTenant(env.Deps).Execute(context.Background(), identitytest.TenantID)
	var stepErr *command.StepError
	if !errors.As(err, &stepErr) || stepErr.Step != command.StepSchema || len(steps) != 0 {
		t.Fatalf("steps = %v, err = %v", steps, err)
	}

	env.Casdoor.Fail("AddApp", errors.New("casdoor down"))
	steps, err = command.NewProvisionTenant(env.Deps).Execute(context.Background(), identitytest.TenantID)
	if !errors.As(err, &stepErr) || stepErr.Step != command.StepKeys || !slices.Equal(steps, []string{command.StepSchema}) {
		t.Fatalf("steps = %v, err = %v", steps, err)
	}
	if env.Store.Tenants[identitytest.TenantID].IsProvisioned() {
		t.Fatal("a failed run must not mark the tenant provisioned")
	}
	provision(t, env, identitytest.TenantID)
}

func TestSuspendAndReactivateTenant(t *testing.T) {
	env := identitytest.NewEnv()
	provision(t, env, identitytest.TenantID)
	if !env.Casdoor.Orgs[identitytest.TenantID].Enabled {
		t.Fatal("a provisioned active tenant must have its organization enabled")
	}
	suspend(t, env, identitytest.TenantID, 3)

	if env.Casdoor.Orgs[identitytest.TenantID].Enabled {
		t.Fatal("organization still enabled")
	}
	for _, app := range env.Casdoor.Apps {
		if app.Enabled {
			t.Fatalf("app %s still enabled", app.AppID)
		}
	}
	if len(env.Store.Revocations) != 1 || env.Store.Revocations[0].Subject != "" || env.Store.Revocations[0].ClientID != "" {
		t.Fatalf("want one tenant-wide revocation: %+v", env.Store.Revocations)
	}

	reactivate := command.NewChangeTenantStatus(env.Deps)
	if err := reactivate.Execute(context.Background(), command.ChangeTenantStatusInput{TenantID: identitytest.TenantID, Status: domain.StatusActive, Version: 2}); err != nil {
		t.Fatal(err)
	}
	if env.Store.Tenants[identitytest.TenantID].Status != domain.StatusSuspended {
		t.Fatal("an older event must not undo a newer status")
	}
	if err := reactivate.Execute(context.Background(), command.ChangeTenantStatusInput{TenantID: identitytest.TenantID, Status: domain.StatusActive, Version: 4}); err != nil {
		t.Fatal(err)
	}
	if !env.Casdoor.Orgs[identitytest.TenantID].Enabled {
		t.Fatal("organization still disabled")
	}
	for _, app := range env.Casdoor.Apps {
		if !app.Enabled {
			t.Fatalf("app %s still disabled", app.AppID)
		}
	}
	want := []string{"tenant.provisioned:success", "tenant.suspended:success", "tenant.reactivated:success"}
	if got := env.Store.ListActions(); !slices.Equal(got, want) {
		t.Fatalf("audit = %v", got)
	}
}

func TestStatusBeforeProvisioningIsKeptForIt(t *testing.T) {
	env := identitytest.NewEnv()
	suspend(t, env, identitytest.TenantID, 1)
	if len(env.Casdoor.Calls) != 0 {
		t.Fatalf("nothing to disable yet: %v", env.Casdoor.Calls)
	}
	provision(t, env, identitytest.TenantID)
	for _, app := range env.Casdoor.Apps {
		if app.Enabled {
			t.Fatalf("app %s of a suspended tenant created enabled", app.AppID)
		}
	}
}

func TestStatusChangeFailsWhenTheIdentityProviderFails(t *testing.T) {
	env := identitytest.NewEnv()
	provision(t, env, identitytest.TenantID)
	env.Casdoor.Fail("UpdateApp", errors.New("casdoor down"))
	err := command.NewChangeTenantStatus(env.Deps).Execute(context.Background(), command.ChangeTenantStatusInput{TenantID: identitytest.TenantID, Status: domain.StatusSuspended, Version: 1})
	if err == nil {
		t.Fatal("want the error, so the event is redelivered")
	}
	if env.Store.Tenants[identitytest.TenantID].Status != domain.StatusActive || len(env.Store.Revocations) != 0 {
		t.Fatal("the registry must stay behind")
	}
}

func TestReconcileProfilesUpdatesOnlyStaleUsers(t *testing.T) {
	env := identitytest.NewEnv()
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
	env := identitytest.NewEnv()
	provision(t, env, identitytest.TenantID)
	env.Casdoor.Fail("ListUsers", errors.New("casdoor down"))
	if _, err := command.NewReconcileProfiles(env.Deps).Execute(context.Background()); err != nil {
		t.Fatalf("a tenant failure is logged, not returned: %v", err)
	}
}

func TestPlatformAdminAppTakesTheSecretFromTheSettings(t *testing.T) {
	env := identitytest.NewEnv()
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
