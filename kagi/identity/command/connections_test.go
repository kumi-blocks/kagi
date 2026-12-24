package command_test

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const decisionsWrite = "mamori:decisions:write"

var kuraConnectionName = domain.BuildAppName(identitytest.TenantID, "kura-connection")

func newConnectedEnv(t *testing.T) identitytest.Env {
	t.Helper()
	env := newEnv()
	env.ConnectKura(decisionsWrite)
	provision(t, env, identitytest.TenantID)
	return env
}

func createKuraConnection(t *testing.T, env identitytest.Env) domain.Connection {
	t.Helper()
	connection, err := command.NewCreateConnection(env.Deps).Execute(tenantCtx(), command.ConnectionInput{Actor: admin, Service: domain.ServiceKura})
	if err != nil {
		t.Fatal(err)
	}
	return connection
}

func TestAPersonConnectsAServiceByItsOwnKey(t *testing.T) {
	env := newConnectedEnv(t)
	created := createKuraConnection(t, env)
	app := env.Directory.Apps[kuraConnectionName]
	if app.Kind != domain.AppKindConnection || app.Service != domain.ServiceKura || app.ClientJWKSURI != identitytest.KuraJWKS || !app.Enabled ||
		!slices.Equal(app.Scopes, []string{decisionsWrite}) || app.ClientID() != identitytest.TenantID.String()+".kura-connection" {
		t.Fatalf("app = %+v", app)
	}
	if created.Status != domain.ConnectionActive || created.ClientID != app.ClientID() || created.CreatedAt.IsZero() {
		t.Fatalf("connection = %+v", created)
	}
	audited := len(env.Store.Audit)
	if last := env.Store.Audit[audited-1]; last.Action != domain.ActionConnectionCreated || last.TargetID != "kura-connection" || last.TenantID != identitytest.TenantID {
		t.Fatalf("audit = %+v", last)
	}
	if again := createKuraConnection(t, env); again.CreatedAt != created.CreatedAt || len(env.Store.Audit) != audited {
		t.Fatalf("again = %+v, audit = %d entries", again, len(env.Store.Audit))
	}
}

func TestCreateConnectionRefusesWhatTheTenantCannotGive(t *testing.T) {
	refuse := func(t *testing.T, env identitytest.Env, actor domain.Actor, service string, want errs.Definition) {
		t.Helper()
		_, err := command.NewCreateConnection(env.Deps).Execute(tenantCtx(), command.ConnectionInput{Actor: actor, Service: service})
		if !errs.HasCode(err, want) {
			t.Errorf("%s = %v, want %s", service, err, want.Code)
		}
		if _, ok := env.Directory.Apps[domain.BuildAppName(identitytest.TenantID, domain.BuildConnectionAppID(service))]; ok {
			t.Errorf("%s was connected", service)
		}
	}
	t.Run("a service with nothing to do in a tenant", func(t *testing.T) {
		env := newConnectedEnv(t)
		refuse(t, env, admin, domain.ServiceKanri, errs.NotFound)
		refuse(t, env, admin, "billing", errs.NotFound)
	})
	t.Run("a service out of the installation", func(t *testing.T) {
		env := newConnectedEnv(t)
		delete(env.Deps.Settings.Services, domain.ServiceKura)
		refuse(t, env, admin, domain.ServiceKura, errs.NotFound)
	})
	t.Run("a service no contract names", func(t *testing.T) {
		env := newConnectedEnv(t)
		env.Deps.Catalog = newEnv().Deps.Catalog
		refuse(t, env, admin, domain.ServiceKura, errs.NotFound)
	})
	t.Run("a product the tenant did not contract", func(t *testing.T) {
		env := newEnv()
		env.ConnectKura(decisionsWrite)
		if _, err := applyState(env, domain.StatusActive, 1, "kura"); err != nil {
			t.Fatal(err)
		}
		refuse(t, env, admin, domain.ServiceKura, errs.ModuleNotContracted)
	})
	t.Run("a person who does not hold the tenant", func(t *testing.T) {
		env := newConnectedEnv(t)
		refuse(t, env, seedSupport(env), domain.ServiceKura, domain.ErrScopeNotHeld)
	})
}

func TestDeletingAConnectionEndsItsTokens(t *testing.T) {
	env := newConnectedEnv(t)
	created := createKuraConnection(t, env)
	remove := command.NewDeleteConnection(env.Deps)
	in := command.ConnectionInput{Actor: admin, Service: domain.ServiceKura}
	env.Store.Revocations = nil
	// the second call is the retry of one that deleted the app and failed before the revocation
	for i, existed := range []bool{true, false} {
		if err := remove.Execute(tenantCtx(), in); err != nil {
			t.Fatal(err)
		}
		if _, ok := env.Directory.Apps[kuraConnectionName]; ok || len(env.Store.Revocations) != i+1 {
			t.Fatalf("connected = %v, revocations = %+v", ok, env.Store.Revocations)
		}
		if r := env.Store.Revocations[i]; r.TenantID != identitytest.TenantID || r.ClientID != created.ClientID || r.Subject != "" {
			t.Fatalf("revocation = %+v", r)
		}
		if last := env.Store.Audit[len(env.Store.Audit)-1]; last.Action != domain.ActionConnectionDeleted || last.Details["existed"] != existed {
			t.Fatalf("audit = %+v", last)
		}
	}
	if again := createKuraConnection(t, env); again.ClientID != created.ClientID {
		t.Fatalf("the client changed: %s, it was %s", again.ClientID, created.ClientID)
	}
	if err := remove.Execute(tenantCtx(), command.ConnectionInput{Actor: admin, Service: "billing"}); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("an unknown service = %v", err)
	}
	env.Directory.Fail("DeleteApp", errors.New("directory down"))
	if err := remove.Execute(tenantCtx(), in); err == nil {
		t.Fatal("the failure was not answered")
	}
}

func TestReconcileConnectionsFollowsTheConfiguration(t *testing.T) {
	env := newConnectedEnv(t)
	createKuraConnection(t, env)
	env.Store.Revocations = nil
	const moved = identitytest.KuraJWKS + "?v=2"
	for _, step := range []struct {
		name, configured, jwksURI string
		changed, revocations      int
		enabled                   bool
	}{
		{"nothing changed", identitytest.KuraJWKS, identitytest.KuraJWKS, 0, 0, true},
		{"the keys at another address", moved, moved, 1, 1, true},
		{"out of the installation", "", moved, 1, 2, false},
		{"still out", "", moved, 0, 2, false},
		{"back", identitytest.KuraJWKS, identitytest.KuraJWKS, 1, 3, true},
	} {
		services := maps.Clone(env.Deps.Settings.Services)
		delete(services, domain.ServiceKura)
		if step.configured != "" {
			services[domain.ServiceKura] = step.configured
		}
		env.Deps.Settings.Services = services
		updated, err := command.NewReconcileConnections(env.Deps).Execute(t.Context())
		app := env.Directory.Apps[kuraConnectionName]
		if err != nil || updated != step.changed || app.Enabled != step.enabled || app.ClientJWKSURI != step.jwksURI || len(env.Store.Revocations) != step.revocations {
			t.Fatalf("%s: updated = %d, %v, app = %+v, revocations = %+v", step.name, updated, err, app, env.Store.Revocations)
		}
	}
}

// TestReconcileConnectionsNeverWidens keeps the consent of the person: a contract that gives the service another scope
// changes only the connection somebody creates again.
func TestReconcileConnectionsNeverWidens(t *testing.T) {
	env := newConnectedEnv(t)
	createKuraConnection(t, env)
	reconcile := func(want ...string) {
		t.Helper()
		if _, err := command.NewReconcileConnections(env.Deps).Execute(t.Context()); err != nil {
			t.Fatal(err)
		}
		if app := env.Directory.Apps[kuraConnectionName]; !slices.Equal(app.Scopes, want) || app.Enabled != (len(want) > 0) {
			t.Fatalf("app = %+v, want %v", app, want)
		}
	}
	env.ConnectKura("mamori:decisions:read")
	reconcile(decisionsWrite)
	createKuraConnection(t, env)
	reconcile("mamori:decisions:read", decisionsWrite)

	env.Deps.Catalog = newEnv().Deps.Catalog
	reconcile()
}

// TestAConnectionOfALostServiceStaysOffAfterASuspension suspends and activates the tenant, which turns its apps on again.
func TestAConnectionOfALostServiceStaysOffAfterASuspension(t *testing.T) {
	env := newEnv()
	env.ConnectKura(decisionsWrite)
	version := int64(0)
	apply := func(status domain.Status) bool {
		t.Helper()
		version++
		if _, err := applyState(env, status, version, "kura", "mamori"); err != nil {
			t.Fatal(err)
		}
		return env.Directory.Apps[kuraConnectionName].Enabled
	}
	apply(domain.StatusActive)
	createKuraConnection(t, env)
	if apply(domain.StatusSuspended) {
		t.Fatal("the connection works in a suspended tenant")
	}
	if _, err := command.NewReconcileConnections(env.Deps).Execute(t.Context()); err != nil || env.Directory.Apps[kuraConnectionName].Enabled {
		t.Fatalf("the start turned the connection of a suspended tenant on, %v", err)
	}
	if !apply(domain.StatusActive) {
		t.Fatal("the connection did not come back with the tenant")
	}
	apply(domain.StatusSuspended)
	delete(env.Deps.Settings.Services, domain.ServiceKura)
	if apply(domain.StatusActive) {
		t.Fatal("the connection of a service out of the installation came back")
	}
}

func TestNoAppRouteReachesAConnection(t *testing.T) {
	env := newConnectedEnv(t)
	createKuraConnection(t, env)
	const appID = "kura-connection"
	if _, err := command.NewReplaceAppScopes(env.Deps).Execute(tenantCtx(), command.ReplaceAppScopesInput{Actor: admin, AppID: appID}); !errs.HasCode(err, errs.NotFound) {
		t.Errorf("scopes = %v", err)
	}
	if _, err := command.NewRotateAppSecret(env.Deps).Execute(tenantCtx(), command.RotateAppSecretInput{Actor: admin, AppID: appID}); !errs.HasCode(err, errs.NotFound) {
		t.Errorf("secret = %v", err)
	}
	if err := command.NewEndPreviousAppSecret(env.Deps).Execute(tenantCtx(), command.EndPreviousAppSecretInput{Actor: admin, AppID: appID}); !errs.HasCode(err, errs.NotFound) {
		t.Errorf("previous secret = %v", err)
	}
	if err := command.NewDeleteApp(env.Deps).Execute(tenantCtx(), command.DeleteAppInput{Actor: admin, AppID: appID}); !errs.HasCode(err, errs.NotFound) {
		t.Errorf("delete = %v", err)
	}
	if _, ok := env.Directory.Apps[kuraConnectionName]; !ok {
		t.Error("the connection is gone")
	}
}

// TestAServiceWithOnlyConnectionsHasNoAppInThePlatform leaves the Kura without a way to get a token of the platform tenant.
func TestAServiceWithOnlyConnectionsHasNoAppInThePlatform(t *testing.T) {
	env := newConnectedEnv(t)
	if _, err := command.NewReconcileServices(env.Deps).Execute(t.Context()); err != nil {
		t.Fatal(err)
	}
	if app, ok := env.Directory.Apps[domain.BuildAppName(identitytest.PlatformID, domain.ServiceKura)]; ok {
		t.Fatalf("app = %+v", app)
	}
	if app := env.Directory.Apps[kanriAppName]; app.Kind != domain.AppKindService {
		t.Fatalf("the Kanri = %+v", app)
	}
}

func TestAConnectionOfOneTenantIsNotInAnother(t *testing.T) {
	env := newConnectedEnv(t)
	createKuraConnection(t, env)
	other := ids.NewV7()
	provision(t, env, other)
	actor := seedAdmin(env, other)
	ctx := identitytest.WithTenant(t.Context(), other)
	if err := command.NewDeleteConnection(env.Deps).Execute(ctx, command.ConnectionInput{Actor: actor, Service: domain.ServiceKura}); err != nil {
		t.Fatal(err)
	}
	if _, ok := env.Directory.Apps[kuraConnectionName]; !ok || actor.Caller != auth.CallerPerson {
		t.Fatal("a person of another tenant deleted the connection")
	}
	if last := env.Store.Revocations[len(env.Store.Revocations)-1]; last.TenantID != other {
		t.Fatalf("revocation = %+v", last)
	}
}
