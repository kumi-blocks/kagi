package httpapi_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
	"github.com/kumi-blocks/libs/kumi-testkit/go/authtest"

	"github.com/kumi-blocks/kagi/kagi/identity/httpapi"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const committedMatrix = "../../api/openapi/kagi.v1.access.csv"

type anyTenant struct{}

func (anyTenant) Resolve(_ context.Context, id ids.UUID) (tenancy.Tenant, error) {
	return tenancy.Tenant{ID: id}, nil
}

func newBareRouter(t *testing.T, installation auth.Installation) http.Handler {
	t.Helper()
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		Installation: installation, Verifier: authtest.NewVerifier(), Resolver: anyTenant{}, Logger: slog.New(slog.DiscardHandler),
		DocsMode: httpapi.DocsProtected, ConsoleClients: consoleVerifier{}, UseCases: httpapi.UseCases{Catalog: loadCatalog(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return router
}

// TestEveryRouteRefusesWhoItsScopeDoesNotTake sends each refused request of the contract to every route (ADR 42).
func TestEveryRouteRefusesWhoItsScopeDoesNotTake(t *testing.T) {
	for _, installation := range []auth.Installation{auth.InstallationSaaS, auth.InstallationBYOC} {
		t.Run(string(installation), func(t *testing.T) {
			policy, err := httpapi.NewRoutePolicy(loadCatalog(t), installation)
			if err != nil {
				t.Fatal(err)
			}
			undenied, err := authtest.FindUndeniedRoutes(newBareRouter(t, installation), policy)
			if err != nil {
				t.Fatal(err)
			}
			for _, route := range undenied {
				t.Error(route)
			}
			if absent := len(policy.ListAbsent()); (absent > 0) != (installation == auth.InstallationBYOC) {
				t.Errorf("%d absent routes", absent)
			}
		})
	}
}

func TestCommittedAccessMatrixIsWhatTheContractSays(t *testing.T) {
	policy, err := httpapi.NewRoutePolicy(loadCatalog(t), auth.InstallationSaaS)
	if err != nil {
		t.Fatal(err)
	}
	if err = authtest.CheckMatrixFile(committedMatrix, policy, *update); err != nil {
		t.Fatal(err)
	}
}

func TestTheOtherRoutesOfTheRouterAskWhatTheyDeclare(t *testing.T) {
	router := newBareRouter(t, auth.InstallationSaaS)
	token := authtest.BuildToken(identitytest.TenantID)
	for name, c := range map[string]struct {
		path, token string
		want        int
	}{
		"ping":                            {"/v1/ping", "", http.StatusOK},
		"docs without a token":            {"/v1/docs/", "", http.StatusUnauthorized},
		"docs":                            {"/v1/docs/", token, http.StatusOK},
		"an unknown path without a token": {"/v1/nothing", "", http.StatusUnauthorized},
		"an unknown path":                 {"/v1/nothing", token, http.StatusNotFound},
		"out of /v1":                      {"/metrics", token, http.StatusNotFound},
	} {
		req := httptest.NewRequest(http.MethodGet, c.path, nil)
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s = %d, want %d", name, rec.Code, c.want)
		}
	}
}

// TestOnlyKumiAuthTellsCallersApart keeps the rule of who calls in the scopes (ADR 42).
func TestOnlyKumiAuthTellsCallersApart(t *testing.T) {
	findings, err := authtest.FindCallerChecks("../..", authtest.CallerCheckException{
		File: "identity/command/deps.go", Function: "IsPlatform",
		Reason: "Tells the tenant of the platform from the others, for its profiles, its trail and its console; never who calls.",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		t.Error(finding)
	}
}
