package command_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func TestCreateAppAnswersTheSecretOnce(t *testing.T) {
	env := newEnv()
	app, err := command.NewCreateApp(env.Deps).Execute(tenantCtx(), command.CreateAppInput{Actor: admin, Name: "Ledger sync", Scopes: []string{"kura:ledgers:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if app.ClientSecret != "secret" || app.ClientID() != identitytest.TenantID.String()+"."+app.AppID || app.Kind != domain.AppKindM2M {
		t.Fatalf("app = %+v", app)
	}
	read, err := env.Deps.Directory.FindApp(tenantCtx(), identitytest.TenantID, app.AppID)
	if err != nil || read.ClientSecret != "" {
		t.Fatalf("read = %+v, %v", read, err)
	}
	if got := env.Store.ListActions(); !slices.Equal(got, []string{"app.created:success"}) {
		t.Fatalf("audit = %v", got)
	}
}

func TestCreateAppRefusesScopesOutsideTheCatalog(t *testing.T) {
	env := newEnv()
	_, err := command.NewCreateApp(env.Deps).Execute(tenantCtx(), command.CreateAppInput{Actor: admin, Name: "x", Scopes: []string{"kura:everything"}})
	if !errs.HasCode(err, domain.ErrScopeNotInCatalog) || len(env.Directory.Apps) != 0 {
		t.Fatalf("err = %v, apps = %d", err, len(env.Directory.Apps))
	}
}

func TestReplaceAppScopesAndDeleteApp(t *testing.T) {
	env := newEnv()
	app, err := command.NewCreateApp(env.Deps).Execute(tenantCtx(), command.CreateAppInput{Actor: admin, Name: "x", Scopes: []string{"kura:ledgers:read"}})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := command.NewReplaceAppScopes(env.Deps).Execute(tenantCtx(), command.ReplaceAppScopesInput{Actor: admin, AppID: app.AppID, Scopes: []string{"nagare:deliveries:read"}})
	if err != nil || !slices.Equal(updated.Scopes, []string{"nagare:deliveries:read"}) {
		t.Fatalf("updated = %+v, %v", updated, err)
	}
	if err = command.NewDeleteApp(env.Deps).Execute(tenantCtx(), command.DeleteAppInput{Actor: admin, AppID: app.AppID}); err != nil {
		t.Fatal(err)
	}
	if len(env.Directory.Apps) != 0 {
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
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	err := command.NewDeleteApp(env.Deps).Execute(tenantCtx(), command.DeleteAppInput{Actor: admin, AppID: domain.ConsoleAppID})
	if !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateAdminApp(t *testing.T) {
	env := newEnv()
	uc := command.NewCreateAdminApp(env.Deps)
	in := command.CreateAdminAppInput{Actor: operator, TenantID: identitytest.TenantID, Name: "Acme admin"}

	if _, err := uc.Execute(tenantCtx(), in); !errs.HasCode(err, errs.InsufficientScope) {
		t.Fatalf("from a tenant: %v", err)
	}
	if _, err := uc.Execute(platformCtx(), in); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("unknown tenant: %v", err)
	}
	provision(t, env, identitytest.TenantID)
	env.Store.Audit = nil
	app, err := uc.Execute(platformCtx(), in)
	if err != nil {
		t.Fatal(err)
	}
	profile, _ := env.Deps.Catalog.FindProfile(domain.ProfileTenantAdmin)
	if !slices.Equal(app.Scopes, profile.Scopes) || app.TenantID != identitytest.TenantID || app.ClientSecret == "" {
		t.Fatalf("app = %+v", app)
	}
	if entries := fmt.Sprintf("%+v", env.Store.Audit); strings.Contains(entries, app.ClientSecret) {
		t.Fatalf("the audit holds the secret: %s", entries)
	}
	checkBothTrails(t, env, domain.ActionTenantAdminApp, domain.ResultSuccess, domain.TargetApp, app.AppID)

	suspend(t, env, identitytest.TenantID, 2)
	if _, err = uc.Execute(platformCtx(), in); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("suspended tenant: %v", err)
	}
}

func TestCreateAdminAppAuditsAFailureInBothTrails(t *testing.T) {
	in := command.CreateAdminAppInput{Actor: operator, TenantID: identitytest.TenantID, Name: "Acme admin"}
	env := newOnboardingEnv(t)
	down := errors.New("directory down")
	env.Directory.Fail("AddApp", down)
	app, err := command.NewCreateAdminApp(env.Deps).Execute(platformCtx(), in)
	if !errors.Is(err, down) {
		t.Fatalf("err = %v", err)
	}
	checkBothTrails(t, env, domain.ActionTenantAdminApp, domain.ResultFailure, domain.TargetApp, app.AppID)

	for name, trail := range map[string]ids.UUID{"the platform's": identitytest.PlatformID, "the customer's": identitytest.TenantID} {
		t.Run(name, func(t *testing.T) {
			env := newOnboardingEnv(t)
			down := errors.New("trail down")
			env.Store.FailAudit = func(entry domain.AuditEntry) error {
				if entry.TenantID == trail && entry.Result == domain.ResultSuccess {
					return down
				}
				return nil
			}
			app, err := command.NewCreateAdminApp(env.Deps).Execute(platformCtx(), in)
			if !errors.Is(err, down) {
				t.Fatalf("err = %v", err)
			}
			checkBothTrails(t, env, domain.ActionTenantAdminApp, domain.ResultFailure, domain.TargetApp, app.AppID)
		})
	}
}

func suspend(t *testing.T, env identitytest.Env, tenantID ids.UUID, version int64) {
	t.Helper()
	_, err := command.NewApplyTenantState(env.Deps).Execute(platformCtx(), command.ApplyTenantStateInput{Actor: kanri, TenantID: tenantID, Status: domain.StatusSuspended, Version: version})
	if err != nil {
		t.Fatal(err)
	}
}

func TestIdentityProvidersAreAttachedToTheConsole(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	env.Discovery.Issuers["https://okta.test"] = domain.IssuerEndpoints{AuthorizationURL: "https://okta.test/a", TokenURL: "https://okta.test/t", UserinfoURL: "https://okta.test/u"}
	provider := domain.IdentityProvider{Name: "okta", Type: domain.ProviderTypeOIDC, Issuer: "https://okta.test", ClientID: "c", ClientSecret: "s", TokenURL: "https://elsewhere.test/t"}

	if _, err := command.NewCreateIdentityProvider(env.Deps).Execute(tenantCtx(), command.IdentityProviderInput{Actor: admin, Provider: domain.IdentityProvider{Name: "x", Type: domain.ProviderTypeOIDC, Issuer: "https://okta.test", ClientID: "c"}}); !errs.HasCode(err, errs.ValidationFailed) {
		t.Fatalf("without secret: %v", err)
	}
	created, err := command.NewCreateIdentityProvider(env.Deps).Execute(tenantCtx(), command.IdentityProviderInput{Actor: admin, Provider: provider})
	if err != nil || created.ClientSecret != "" || created.TokenURL != "https://okta.test/t" || created.UserinfoURL != "https://okta.test/u" {
		t.Fatalf("created = %+v, %v", created, err)
	}
	console := env.Directory.Apps[domain.BuildConsoleAppName(identitytest.TenantID)]
	if !slices.Equal(console.Providers, []string{"okta"}) {
		t.Fatalf("console providers = %v", console.Providers)
	}

	provider.ClientSecret, provider.DisplayName = "", "Okta"
	if _, err = command.NewReplaceIdentityProvider(env.Deps).Execute(tenantCtx(), command.IdentityProviderInput{Actor: admin, Provider: provider}); err != nil {
		t.Fatal(err)
	}
	stored := env.Directory.Providers[domain.BuildProviderKey(identitytest.TenantID, "okta")]
	if stored.ClientSecret != "s" || stored.DisplayName != "Okta" || stored.AuthorizationURL != "https://okta.test/a" {
		t.Fatalf("stored = %+v", stored)
	}

	if err = command.NewDeleteIdentityProvider(env.Deps).Execute(tenantCtx(), command.DeleteIdentityProviderInput{Actor: admin, Name: "okta"}); err != nil {
		t.Fatal(err)
	}
	if console = env.Directory.Apps[domain.BuildConsoleAppName(identitytest.TenantID)]; len(console.Providers) != 0 || len(env.Directory.Providers) != 0 {
		t.Fatalf("provider left: %v %v", console.Providers, env.Directory.Providers)
	}
	if err = command.NewDeleteIdentityProvider(env.Deps).Execute(tenantCtx(), command.DeleteIdentityProviderInput{Actor: admin, Name: "okta"}); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestIdentityProviderOfAnIssuerThatDoesNotAnswerIsNeitherSavedNorAttached(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	provider := domain.IdentityProvider{Name: "corp", Type: domain.ProviderTypeOIDC, Issuer: "https://silent.test", ClientID: "c", ClientSecret: "s"}

	_, err := command.NewCreateIdentityProvider(env.Deps).Execute(tenantCtx(), command.IdentityProviderInput{Actor: admin, Provider: provider})
	if !errs.HasCode(err, domain.ErrIssuerDiscovery) {
		t.Fatalf("err = %v", err)
	}
	console := env.Directory.Apps[domain.BuildConsoleAppName(identitytest.TenantID)]
	if len(env.Directory.Providers) != 0 || len(console.Providers) != 0 {
		t.Fatalf("provider kept: %v %v", env.Directory.Providers, console.Providers)
	}
}

func TestGoogleProviderNeedsNoDiscovery(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	provider := domain.IdentityProvider{Name: "google", Type: domain.ProviderTypeGoogle, ClientID: "g", ClientSecret: "s", TokenURL: "https://ignored.test"}
	created, err := command.NewCreateIdentityProvider(env.Deps).Execute(tenantCtx(), command.IdentityProviderInput{Actor: admin, Provider: provider})
	if err != nil || created.TokenURL != "" || created.Type != domain.ProviderTypeGoogle {
		t.Fatalf("created = %+v, %v", created, err)
	}
}
