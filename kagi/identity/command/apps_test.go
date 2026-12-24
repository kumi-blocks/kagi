package command_test

import (
	"slices"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"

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

func TestASecretThatEndsAtOnceTakesTheTokensOfTheAppWithIt(t *testing.T) {
	env := newEnv()
	app, err := command.NewCreateApp(env.Deps).Execute(tenantCtx(), command.CreateAppInput{Actor: admin, Name: "x", Scopes: []string{"kura:ledgers:read"}})
	if err != nil {
		t.Fatal(err)
	}
	rotate := func(secret string, overlap time.Duration) {
		t.Helper()
		env.Deps.GenerateSecret = func() (string, error) { return secret, nil }
		rotated, rotateErr := command.NewRotateAppSecret(env.Deps).Execute(tenantCtx(), command.RotateAppSecretInput{Actor: admin, AppID: app.AppID, Overlap: overlap})
		if rotateErr != nil || rotated.ClientSecret != secret || rotated.PreviousSecretExpiresAt.IsZero() != (overlap == 0) {
			t.Fatalf("rotated = %+v, %v", rotated, rotateErr)
		}
		if stored := env.Directory.Apps[app.Name()]; stored.ClientSecret != secret || !stored.PreviousSecretExpiresAt.Equal(rotated.PreviousSecretExpiresAt) {
			t.Fatalf("stored = %+v", stored)
		}
	}
	checkRevocations := func(when string, want int) {
		t.Helper()
		if len(env.Store.Revocations) != want {
			t.Fatalf("%s: %d revocations, want %d", when, len(env.Store.Revocations), want)
		}
		for _, r := range env.Store.Revocations {
			if r.ClientID != app.ClientID() || r.Subject != "" {
				t.Fatalf("revocation = %+v", r)
			}
		}
	}

	rotate("second", time.Hour)
	checkRevocations("with an overlap", 0)
	rotate("third", time.Hour)
	checkRevocations("the first secret ended before its time", 1)
	if err = command.NewEndPreviousAppSecret(env.Deps).Execute(tenantCtx(), command.EndPreviousAppSecretInput{Actor: admin, AppID: app.AppID}); err != nil {
		t.Fatal(err)
	}
	if stored := env.Directory.Apps[app.Name()]; stored.ClientSecret != "third" || !stored.PreviousSecretExpiresAt.IsZero() {
		t.Fatalf("stored = %+v", stored)
	}
	checkRevocations("the previous secret ended", 2)
	rotate("fourth", 0)
	checkRevocations("without an overlap", 3)
	want := []string{"app.created:success", "app.secret_rotated:success", "app.secret_rotated:success", "app.previous_secret_ended:success", "app.secret_rotated:success"}
	if got := env.Store.ListActions(); !slices.Equal(got, want) {
		t.Fatalf("audit = %v", got)
	}
}

func TestRotatingASecretTakesTheScopesOfTheApp(t *testing.T) {
	env := newEnv()
	target := domain.BuildM2MApp(identitytest.TenantID, "payments", "Payments", "first", []string{"kura:ledgers:read", "kura:transactions:write"})
	holder := domain.BuildM2MApp(identitytest.TenantID, "erp", "ERP", "s", []string{"kagi:apps:write", "kura:ledgers:read"})
	env.Directory.Apps[target.Name()], env.Directory.Apps[holder.Name()] = target, holder
	actor := domain.Actor{Subject: holder.ClientID(), ClientID: holder.ClientID(), TenantID: identitytest.TenantID, Caller: auth.CallerApp, Channel: domain.ChannelAPI}

	rotated, err := command.NewRotateAppSecret(env.Deps).Execute(tenantCtx(), command.RotateAppSecretInput{Actor: actor, AppID: target.AppID, Overlap: time.Hour})
	if !errs.HasCode(err, domain.ErrScopeNotHeld) || rotated.ClientSecret != "" || env.Directory.Apps[target.Name()].ClientSecret != "first" {
		t.Fatalf("rotated = %+v, %v", rotated, err)
	}
	if _, err = command.NewRotateAppSecret(env.Deps).Execute(tenantCtx(), command.RotateAppSecretInput{Actor: admin, AppID: target.AppID}); err != nil {
		t.Fatal(err)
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
