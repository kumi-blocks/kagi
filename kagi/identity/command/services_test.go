package command_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const kanriJWKS = "https://kanri.kumi.test/.well-known/jwks.json"

var kanriAppName = domain.BuildAppName(identitytest.PlatformID, domain.ServiceKanri)

func reconcileServices(t *testing.T, env identitytest.Env, jwksURI string) int {
	t.Helper()
	env.Deps.Settings.Services = map[string]string{}
	if jwksURI != "" {
		env.Deps.Settings.Services[domain.ServiceKanri] = jwksURI
	}
	updated, err := command.NewReconcileServices(env.Deps).Execute(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return updated
}

func TestReconcileServicesFollowsTheConfiguration(t *testing.T) {
	env := newEnv()
	generated := 0
	env.Deps.GenerateSecret = func() (string, error) {
		generated++
		return "generated-" + string(rune('0'+generated)), nil
	}
	for _, step := range []struct {
		name        string
		jwksURI     string
		changed     int
		secret      string
		enabled     bool
		revocations int
	}{
		{"without the Kanri", "", 0, "", false, 0},
		{"in the list", kanriJWKS, 1, "generated-1", true, 0},
		{"again", kanriJWKS, 0, "generated-1", true, 0},
		{"by the keys at another address", kanriJWKS + "?v=2", 1, "generated-1", true, 1},
		{"out of the list", "", 1, "generated-1", false, 2},
		{"still out of the list", "", 0, "generated-1", false, 2},
		{"back in the list", kanriJWKS, 1, "generated-1", true, 3},
	} {
		updated := reconcileServices(t, env, step.jwksURI)
		app, ok := env.Directory.Apps[kanriAppName]
		if updated != step.changed || ok != (step.secret != "") || app.ClientSecret != step.secret || app.Enabled != step.enabled {
			t.Fatalf("%s: updated = %d, app = %+v", step.name, updated, app)
		}
		if ok && (app.Kind != domain.AppKindService || app.ClientID() != identitytest.KanriClientID || !slices.Equal(app.Scopes, []string{"kagi:tenants:apply"})) {
			t.Fatalf("%s: app = %+v", step.name, app)
		}
		if step.enabled && app.ClientJWKSURI != step.jwksURI {
			t.Fatalf("%s: keys = %+v", step.name, app)
		}
		if len(env.Store.Revocations) != step.revocations {
			t.Fatalf("%s: revocations = %+v", step.name, env.Store.Revocations)
		}
	}
	last := env.Store.Revocations[len(env.Store.Revocations)-1]
	if last.TenantID != identitytest.PlatformID || last.ClientID != identitytest.KanriClientID || last.Subject != "" {
		t.Fatalf("revocation = %+v", last)
	}
	entry := env.Store.Audit[0]
	if entry.TenantID != identitytest.PlatformID || entry.Action != domain.ActionServiceUpdated || entry.Actor.Channel != domain.ChannelWorker || entry.TargetID != domain.ServiceKanri {
		t.Fatalf("audit = %+v", entry)
	}
}

// TestReconcileServicesTakesOverTheAppOfBefore leaves the app only with the keys of the service: the secret it had and
// the tokens it got stop working.
func TestReconcileServicesTakesOverTheAppOfBefore(t *testing.T) {
	env := newEnv()
	env.Directory.Apps[kanriAppName] = domain.BuildM2MApp(identitytest.PlatformID, domain.ServiceKanri, "Kanri", "s1", []string{"kagi:tenants:write"})
	if updated := reconcileServices(t, env, kanriJWKS); updated != 1 {
		t.Fatalf("updated = %d", updated)
	}
	if app := env.Directory.Apps[kanriAppName]; app.Kind != domain.AppKindService || app.ClientJWKSURI != kanriJWKS || app.ClientSecret == "s1" || !app.Enabled || len(env.Store.Revocations) != 1 {
		t.Fatalf("app = %+v, revocations = %+v", app, env.Store.Revocations)
	}
}

func TestReconcileServicesAnswersTheFailure(t *testing.T) {
	env := newEnv()
	env.Directory.Fail("AddApp", errors.New("directory down"))
	if updated, err := command.NewReconcileServices(env.Deps).Execute(context.Background()); err == nil || updated != 0 {
		t.Fatalf("updated = %d, %v", updated, err)
	}
}

func TestNoAppRouteReachesTheAppOfAService(t *testing.T) {
	env := newEnv()
	reconcileServices(t, env, kanriJWKS)
	platformOperator := domain.Actor{Subject: operatorID.String(), ClientID: "console", TenantID: identitytest.PlatformID, Caller: auth.CallerOperator, Channel: domain.ChannelAPI, MFA: true}
	_, err := command.NewReplaceAppScopes(env.Deps).Execute(platformCtx(), command.ReplaceAppScopesInput{Actor: platformOperator, AppID: domain.ServiceKanri})
	if err == nil {
		t.Error("the scopes of the Kanri's app changed")
	}
	if err = command.NewDeleteApp(env.Deps).Execute(platformCtx(), command.DeleteAppInput{Actor: platformOperator, AppID: domain.ServiceKanri}); err == nil {
		t.Error("the Kanri's app was deleted")
	}
	if _, err = command.NewRotateAppSecret(env.Deps).Execute(platformCtx(), command.RotateAppSecretInput{Actor: platformOperator, AppID: domain.ServiceKanri}); err == nil {
		t.Error("the secret of the Kanri's app was answered")
	}
	if _, ok := env.Directory.Apps[kanriAppName]; !ok {
		t.Fatal("the Kanri's app is gone")
	}
}
