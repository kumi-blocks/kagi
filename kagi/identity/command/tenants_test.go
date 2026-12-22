package command_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-storage/go/storage/storagetest"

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

var kanri = domain.Actor{Subject: identitytest.KanriClientID, ClientID: identitytest.KanriClientID, TenantID: identitytest.PlatformID, Channel: domain.ChannelAPI, IP: "10.0.0.2"}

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
	if env.Directory.Orgs[identitytest.TenantID].Enabled != enabled {
		t.Fatalf("organization enabled = %v, want %v", !enabled, enabled)
	}
	for _, app := range env.Directory.Apps {
		if app.TenantID == identitytest.TenantID && app.Enabled != enabled {
			t.Fatalf("app %s enabled = %v, want %v", app.AppID, app.Enabled, enabled)
		}
	}
}

func TestProvisionTenantIsIdempotent(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	provision(t, env, identitytest.TenantID)

	org := env.Directory.Orgs[identitytest.TenantID]
	if !org.MFARequired || org.MinPasswordLength != 12 {
		t.Fatalf("org = %+v", org)
	}
	console := env.Directory.Apps[domain.BuildConsoleAppName(identitytest.TenantID)]
	if console.Kind != domain.AppKindConsole || !console.Enabled || console.Lockout.MaxFailedSignins != 5 || len(console.RedirectURIs) != 1 {
		t.Fatalf("console = %+v", console)
	}
	adminApp := env.Directory.Apps[domain.BuildAppName(identitytest.TenantID, domain.AdminAppID)]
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
	env.Directory.Fail("AddApp", errors.New("directory down"))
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
	if _, ok := env.Directory.Apps[domain.BuildAppName(identitytest.TenantID, domain.AdminAppID)]; !ok {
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

// TestApplyTenantStateRefusesWhoIsNotTheKanri: the scope is not enough, because a person or another app of the platform
// would skip the Kanri's second factor, contract and audit. The platform's trail keeps the refusal.
func TestApplyTenantStateRefusesWhoIsNotTheKanri(t *testing.T) {
	platform := func(subject, app string) domain.Actor {
		return domain.Actor{Subject: subject, ClientID: identitytest.PlatformID.String() + "." + app, TenantID: identitytest.PlatformID, Channel: domain.ChannelAPI, MFA: true}
	}
	adminApp := identitytest.PlatformID.String() + "." + domain.AdminAppID
	for name, tc := range map[string]struct {
		actor   domain.Actor
		noKanri bool
	}{
		"an operator with the second factor":       {actor: operator},
		"the platform's admin app":                 {actor: platform(adminApp, domain.AdminAppID)},
		"a person with a token of the Kanri's app": {actor: platform(operatorID.String(), domain.KanriAppID)},
		"the Kanri's app without the setting":      {actor: kanri, noKanri: true},
		"an empty client without the setting":      {actor: domain.Actor{TenantID: identitytest.PlatformID, Channel: domain.ChannelAPI}, noKanri: true},
	} {
		t.Run(name, func(t *testing.T) {
			env := newEnv()
			mustApplyState(t, env, domain.StatusActive, 1)
			env.Store.Audit = nil
			if tc.noKanri {
				env.Deps.Settings.KanriSecret = ""
			}
			calls := len(env.Directory.Calls)
			in := command.ApplyTenantStateInput{Actor: tc.actor, TenantID: identitytest.TenantID, Status: domain.StatusSuspended, Version: 2}
			_, err := command.NewApplyTenantState(env.Deps).Execute(platformCtx(), in)
			if !errs.HasCode(err, errs.InsufficientScope) || strings.Contains(err.Error(), "KAGI_KANRI_SECRET") != tc.noKanri {
				t.Fatalf("err = %v", err)
			}
			if stored := env.Store.Tenants[identitytest.TenantID]; stored.Version != 1 || !stored.IsActive() || len(env.Directory.Calls) != calls || len(env.Store.Revocations) != 0 {
				t.Fatalf("tenant = %+v, calls = %v, revocations = %+v", stored, env.Directory.Calls[calls:], env.Store.Revocations)
			}
			if len(env.Store.Audit) != 1 {
				t.Fatalf("audit = %+v", env.Store.Audit)
			}
			entry := env.Store.Audit[0]
			if entry.TenantID != identitytest.PlatformID || entry.Action != domain.ActionTenantSuspended || entry.Result != domain.ResultFailure ||
				entry.ErrorCode != string(errs.InsufficientScope.Code) || entry.Actor != tc.actor || entry.TargetType != domain.TargetTenant ||
				entry.TargetID != identitytest.TenantID.String() {
				t.Fatalf("entry = %+v", entry)
			}
		})
	}
}

func TestApplyTenantStateIsIdempotentByVersion(t *testing.T) {
	env := newEnv()
	mustApplyState(t, env, domain.StatusActive, 2, "kura")
	calls, audited := len(env.Directory.Calls), len(env.Store.Audit)

	tenant := mustApplyState(t, env, domain.StatusSuspended, 2)
	if tenant.Status != domain.StatusActive || !slices.Equal(tenant.Products, []string{"kura"}) {
		t.Fatalf("the applied version changes nothing: %+v", tenant)
	}
	_, err := applyState(env, domain.StatusSuspended, 1)
	var stale *domain.StaleVersionError
	if !errors.As(err, &stale) || stale.AppliedVersion != 2 || !errs.HasCode(err, domain.ErrTenantVersionBehind) {
		t.Fatalf("older version: %v", err)
	}
	if len(env.Directory.Calls) != calls || len(env.Store.Audit) != audited || env.Store.Tenants[identitytest.TenantID].Status != domain.StatusActive {
		t.Fatalf("calls = %v, audit = %v", env.Directory.Calls[calls:], env.Store.ListActions())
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
	if len(env.Directory.Calls) != 0 || len(env.Store.Tenants) != 0 {
		t.Fatalf("calls = %v, tenants = %v", env.Directory.Calls, env.Store.Tenants)
	}
}

// TestATenantWithoutAProductKeepsItsIdentity follows ADR 41: a BYOC tenant has only kiroku in products, and a tenant
// may have nothing. Its admin holds the scopes of the platform modules, and only the products it lacks are refused.
func TestATenantWithoutAProductKeepsItsIdentity(t *testing.T) {
	for name, products := range map[string][]string{"only kiroku": {"kiroku"}, "nothing": nil} {
		t.Run(name, func(t *testing.T) {
			env := newEnv()
			tenant := mustApplyState(t, env, domain.StatusActive, 1, products...)
			if !tenant.IsUsable() {
				t.Fatalf("tenant = %+v", tenant)
			}
			checkEnabled(t, env, true)
			onboarded, err := onboard(env, domain.ProfileTenantAdmin)
			if err != nil {
				t.Fatal(err)
			}
			held := env.Directory.Users[onboarded.User.ID].EffectiveScopes
			for _, scope := range []string{"kanri:tenant:read", "kagi:users:write", "kagi:profiles:write", "kagi:audit:read"} {
				if !slices.Contains(held, scope) {
					t.Errorf("the admin lacks %s", scope)
				}
			}

			createProfile(t, env, "people", "kagi:users:read")
			create := func(scope string) error {
				_, err := command.NewCreateProfile(env.Deps).Execute(tenantCtx(), command.ProfileInput{Actor: admin, Name: "other", Scopes: []string{scope}})
				return err
			}
			if err = create("kura:ledgers:read"); !errs.HasCode(err, errs.ModuleNotContracted) {
				t.Errorf("a scope of kura = %v", err)
			}
			if err = create("kiroku:audit:read"); errs.HasCode(err, errs.ModuleNotContracted) == slices.Contains(products, "kiroku") {
				t.Errorf("a scope of kiroku = %v", err)
			}
		})
	}
}

func TestApplyTenantStateLeavesTheRegistryBehindWhenTheIdentityProviderFails(t *testing.T) {
	env := newEnv()
	mustApplyState(t, env, domain.StatusActive, 1)
	env.Directory.Fail("UpdateApp", errors.New("directory down"))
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
	env.Directory.Users[stale] = domain.User{ID: stale, TenantID: identitytest.TenantID, Username: "old", Profiles: []string{domain.ProfileTenantAdmin}, EffectiveScopes: []string{"kagi:roles:read"}}

	updated, err := command.NewReconcileProfiles(env.Deps).Execute(context.Background())
	if err != nil || updated != 1 {
		t.Fatalf("updated = %d, %v", updated, err)
	}
	profile, _ := env.Deps.Catalog.FindProfile(domain.ProfileTenantAdmin)
	if !slices.Equal(env.Directory.Users[stale].EffectiveScopes, domain.NormalizeScopes(append(profile.Scopes, env.Deps.Catalog.ListBaseline()...))) {
		t.Fatalf("stale user = %v", env.Directory.Users[stale].EffectiveScopes)
	}
	if got := env.Directory.Users[current.ID].EffectiveScopes; !slices.Equal(got, current.EffectiveScopes) {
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
	env.Directory.Fail("ListUsers", errors.New("directory down"))
	if _, err := command.NewReconcileProfiles(env.Deps).Execute(context.Background()); err != nil {
		t.Fatalf("a tenant failure is logged, not returned: %v", err)
	}
}

func TestPlatformAdminAppTakesTheSecretFromTheSettings(t *testing.T) {
	env := newEnv()
	env.Deps.Settings.PlatformAdminSecret = "from-the-environment"
	provision(t, env, identitytest.PlatformID)
	provision(t, env, identitytest.TenantID)

	platformAdmin := env.Directory.Apps[domain.BuildAppName(identitytest.PlatformID, domain.AdminAppID)]
	tenantAdmin := env.Directory.Apps[domain.BuildAppName(identitytest.TenantID, domain.AdminAppID)]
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

func TestTheKanriAppIsOnlyInThePlatformAndOnlyWithTheSetting(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.PlatformID)
	provision(t, env, identitytest.PlatformID)
	provision(t, env, identitytest.TenantID)
	app, ok := env.Directory.Apps[domain.BuildAppName(identitytest.PlatformID, domain.KanriAppID)]
	if !ok || app.ClientID() != identitytest.KanriClientID || app.ClientSecret != env.Deps.Settings.KanriSecret || app.Kind != domain.AppKindM2M ||
		!app.Enabled || !slices.Equal(app.Scopes, []string{"kagi:tenants:write"}) {
		t.Fatalf("app = %+v", app)
	}
	if err := env.Deps.Catalog.ValidateScopes(app.Scopes); err != nil {
		t.Fatal(err)
	}
	if _, ok = env.Directory.Apps[domain.BuildAppName(identitytest.TenantID, domain.KanriAppID)]; ok {
		t.Fatal("a customer tenant got the Kanri's app")
	}

	without := newEnv()
	without.Deps.Settings.KanriSecret = ""
	provision(t, without, identitytest.PlatformID)
	if _, ok = without.Directory.Apps[domain.BuildAppName(identitytest.PlatformID, domain.KanriAppID)]; ok {
		t.Fatal("an installation without the Kanri got its app")
	}
}

// TestAClosedTenantLosesItsLogosAfterTheRetention follows ADR 33 answer 2: the files of a closed tenant go once the
// retention passes, audited in the tenant, and a tenant reopened in time keeps them.
func TestAClosedTenantLosesItsLogosAfterTheRetention(t *testing.T) {
	env, fake := newLogoEnv(t)
	mustApplyState(t, env, domain.StatusActive, 1)
	replace := command.NewReplaceLogo(env.Deps)
	for _, variant := range []domain.LogoVariant{domain.LogoLight, domain.LogoDark} {
		if _, err := replace.Execute(tenantCtx(), command.ReplaceLogoInput{Actor: admin, Variant: variant, Image: buildLogoPNG(t, 10)}); err != nil {
			t.Fatal(err)
		}
	}
	purge := command.NewPurgeClosedTenants(env.Deps)
	closed := mustApplyState(t, env, domain.StatusClosed, 2)
	if closed.ClosedAt == nil || !closed.ClosedAt.Equal(identitytest.Start) {
		t.Fatalf("closed = %+v", closed)
	}
	env.Clock.Advance(env.Deps.Settings.TenantPurgeAfter - time.Hour)
	if err := purge.Execute(context.Background()); err != nil || fake.CountObjects(storagetest.BucketName) != 2 {
		t.Fatalf("before the retention: %v, objects = %d", err, fake.CountObjects(storagetest.BucketName))
	}

	reopened := mustApplyState(t, env, domain.StatusActive, 3)
	env.Clock.Advance(2 * time.Hour)
	if err := purge.Execute(context.Background()); err != nil || reopened.ClosedAt != nil || fake.CountObjects(storagetest.BucketName) != 2 {
		t.Fatalf("a tenant reopened: %v, %+v, objects = %d", err, reopened, fake.CountObjects(storagetest.BucketName))
	}

	mustApplyState(t, env, domain.StatusClosed, 4)
	env.Clock.Advance(env.Deps.Settings.TenantPurgeAfter + time.Minute)
	if err := purge.Execute(context.Background()); err != nil || fake.CountObjects(storagetest.BucketName) != 0 {
		t.Fatalf("after the retention: %v, objects = %d", err, fake.CountObjects(storagetest.BucketName))
	}
	tenant, _ := env.Store.GetTenant(tenantCtx(), identitytest.TenantID)
	last := env.Store.Audit[len(env.Store.Audit)-1]
	if tenant.PurgedAt == nil || last.Action != domain.ActionTenantPurged || last.Details["logos_deleted"] != 2 || last.Actor.Channel != domain.ChannelWorker {
		t.Fatalf("tenant = %+v, audit = %+v", tenant, last)
	}
	audits := len(env.Store.Audit)
	if err := purge.Execute(context.Background()); err != nil || len(env.Store.Audit) != audits {
		t.Fatalf("a purged tenant is purged again: %v", err)
	}
}

func TestThePurgeWaitsForABrandingBucket(t *testing.T) {
	env := newEnv()
	mustApplyState(t, env, domain.StatusActive, 1)
	mustApplyState(t, env, domain.StatusClosed, 2)
	env.Clock.Advance(env.Deps.Settings.TenantPurgeAfter + time.Hour)
	if err := command.NewPurgeClosedTenants(env.Deps).Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tenant, _ := env.Store.GetTenant(tenantCtx(), identitytest.TenantID); tenant.PurgedAt != nil {
		t.Fatalf("purged without a bucket: %+v", tenant)
	}
}
