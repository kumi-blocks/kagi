package command_test

import (
	"context"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func TestCreateAppAnswersTheSecretOnce(t *testing.T) {
	env := identitytest.NewEnv()
	app, err := command.NewCreateApp(env.Deps).Execute(tenantCtx(), command.CreateAppInput{Actor: admin, Name: "Ledger sync", Scopes: []string{"ledger:ledgers:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if app.ClientSecret != "secret" || app.ClientID() != identitytest.TenantID.String()+"."+app.AppID || app.Kind != domain.AppKindM2M {
		t.Fatalf("app = %+v", app)
	}
	read, err := env.Deps.Casdoor.FindApp(tenantCtx(), identitytest.TenantID, app.AppID)
	if err != nil || read.ClientSecret != "" {
		t.Fatalf("read = %+v, %v", read, err)
	}
	if got := env.Store.ListActions(); !slices.Equal(got, []string{"app.created:success"}) {
		t.Fatalf("audit = %v", got)
	}
}

func TestCreateAppRefusesScopesOutsideTheCatalog(t *testing.T) {
	env := identitytest.NewEnv()
	_, err := command.NewCreateApp(env.Deps).Execute(tenantCtx(), command.CreateAppInput{Actor: admin, Name: "x", Scopes: []string{"ledger:everything"}})
	if !errs.HasCode(err, domain.ErrScopeNotInCatalog) || len(env.Casdoor.Apps) != 0 {
		t.Fatalf("err = %v, apps = %d", err, len(env.Casdoor.Apps))
	}
}

func TestReplaceAppScopesAndDeleteApp(t *testing.T) {
	env := identitytest.NewEnv()
	app, err := command.NewCreateApp(env.Deps).Execute(tenantCtx(), command.CreateAppInput{Actor: admin, Name: "x", Scopes: []string{"ledger:ledgers:read"}})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := command.NewReplaceAppScopes(env.Deps).Execute(tenantCtx(), command.ReplaceAppScopesInput{Actor: admin, AppID: app.AppID, Scopes: []string{"webhooks:deliveries:read"}})
	if err != nil || !slices.Equal(updated.Scopes, []string{"webhooks:deliveries:read"}) {
		t.Fatalf("updated = %+v, %v", updated, err)
	}
	if err = command.NewDeleteApp(env.Deps).Execute(tenantCtx(), command.DeleteAppInput{Actor: admin, AppID: app.AppID}); err != nil {
		t.Fatal(err)
	}
	if len(env.Casdoor.Apps) != 0 {
		t.Fatal("app not deleted")
	}
	if rev := env.Store.Revocations[0]; rev.ClientID != app.ClientID() || rev.Subject != "" {
		t.Fatalf("revocation = %+v", rev)
	}
	err = command.NewDeleteApp(env.Deps).Execute(tenantCtx(), command.DeleteAppInput{Actor: admin, AppID: app.AppID})
	if !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestTheConsoleIsNotAnApp(t *testing.T) {
	env := identitytest.NewEnv()
	provision(t, env, identitytest.TenantID)
	err := command.NewDeleteApp(env.Deps).Execute(tenantCtx(), command.DeleteAppInput{Actor: admin, AppID: domain.ConsoleAppID})
	if !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateAdminApp(t *testing.T) {
	env := identitytest.NewEnv()
	uc := command.NewCreateAdminApp(env.Deps)
	platformCtx := identitytest.WithTenant(context.Background(), identitytest.PlatformID)
	in := command.CreateAdminAppInput{Actor: admin, TenantID: identitytest.TenantID, Name: "Acme admin"}

	if _, err := uc.Execute(tenantCtx(), in); !errs.HasCode(err, errs.InsufficientScope) {
		t.Fatalf("from a tenant: %v", err)
	}
	if _, err := uc.Execute(platformCtx, in); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("unknown tenant: %v", err)
	}
	provision(t, env, identitytest.TenantID)
	app, err := uc.Execute(platformCtx, in)
	if err != nil {
		t.Fatal(err)
	}
	profile, _ := env.Deps.Catalog.FindProfile(domain.ProfileTenantAdmin)
	if !slices.Equal(app.Scopes, profile.Scopes) || app.TenantID != identitytest.TenantID || app.ClientSecret == "" {
		t.Fatalf("app = %+v", app)
	}
	last := env.Store.Audit[len(env.Store.Audit)-1]
	if last.TenantID != identitytest.TenantID || last.Action != domain.ActionTenantAdminApp {
		t.Fatalf("the audit goes to the target tenant: %+v", last)
	}

	suspend(t, env, identitytest.TenantID, 2)
	if _, err = uc.Execute(platformCtx, in); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("suspended tenant: %v", err)
	}
}

func suspend(t *testing.T, env identitytest.Env, tenantID ids.UUID, version int64) {
	t.Helper()
	err := command.NewChangeTenantStatus(env.Deps).Execute(context.Background(), command.ChangeTenantStatusInput{TenantID: tenantID, Status: domain.StatusSuspended, Version: version})
	if err != nil {
		t.Fatal(err)
	}
}

func TestIdentityProvidersAreAttachedToTheConsole(t *testing.T) {
	env := identitytest.NewEnv()
	provision(t, env, identitytest.TenantID)
	provider := domain.IdentityProvider{Name: "okta", Issuer: "https://okta.test", ClientID: "c", ClientSecret: "s", AuthorizationURL: "https://okta.test/a", TokenURL: "https://okta.test/t", UserinfoURL: "https://okta.test/u"}

	if _, err := command.NewCreateIdentityProvider(env.Deps).Execute(tenantCtx(), command.IdentityProviderInput{Actor: admin, Provider: domain.IdentityProvider{Name: "x"}}); !errs.HasCode(err, errs.ValidationFailed) {
		t.Fatalf("without secret: %v", err)
	}
	created, err := command.NewCreateIdentityProvider(env.Deps).Execute(tenantCtx(), command.IdentityProviderInput{Actor: admin, Provider: provider})
	if err != nil || created.ClientSecret != "" {
		t.Fatalf("created = %+v, %v", created, err)
	}
	console := env.Casdoor.Apps[domain.BuildConsoleAppName(identitytest.TenantID)]
	if !slices.Equal(console.Providers, []string{"okta"}) {
		t.Fatalf("console providers = %v", console.Providers)
	}

	provider.ClientSecret, provider.DisplayName = "", "Okta"
	if _, err = command.NewReplaceIdentityProvider(env.Deps).Execute(tenantCtx(), command.IdentityProviderInput{Actor: admin, Provider: provider}); err != nil {
		t.Fatal(err)
	}
	stored := env.Casdoor.Providers[domain.BuildProviderKey(identitytest.TenantID, "okta")]
	if stored.ClientSecret != "s" || stored.DisplayName != "Okta" {
		t.Fatalf("stored = %+v", stored)
	}

	if err = command.NewDeleteIdentityProvider(env.Deps).Execute(tenantCtx(), command.DeleteIdentityProviderInput{Actor: admin, Name: "okta"}); err != nil {
		t.Fatal(err)
	}
	if console = env.Casdoor.Apps[domain.BuildConsoleAppName(identitytest.TenantID)]; len(console.Providers) != 0 || len(env.Casdoor.Providers) != 0 {
		t.Fatalf("provider left: %v %v", console.Providers, env.Casdoor.Providers)
	}
	if err = command.NewDeleteIdentityProvider(env.Deps).Execute(tenantCtx(), command.DeleteIdentityProviderInput{Actor: admin, Name: "okta"}); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("second delete: %v", err)
	}
}
