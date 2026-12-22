package httpapi_test

import (
	"bytes"
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-openapi/go/apierr"
	"go.yaml.in/yaml/v3"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/catalog"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
	"github.com/kumi-blocks/kagi/kagi/identity/httpapi"
)

const committedSpec = "../../api/openapi/kagi.v1.yaml"

var update = flag.Bool("update", false, "write the OpenAPI document the code serves to "+committedSpec)

var recorder = apierr.NewRecorder()

func TestMain(m *testing.M) {
	flag.Parse()
	code := m.Run()
	if code == 0 {
		code = checkDeclaredCodes()
	}
	os.Exit(code)
}

func checkDeclaredCodes() int {
	scopes, err := catalog.Load()
	if err != nil {
		os.Stderr.WriteString(err.Error() + "\n")
		return 1
	}
	spec, err := httpapi.ExportSpec(scopes)
	if err != nil {
		os.Stderr.WriteString(err.Error() + "\n")
		return 1
	}
	undeclared, err := recorder.FindUndeclared(spec)
	if err != nil || len(undeclared) > 0 {
		os.Stderr.WriteString("routes answered codes they do not declare: " + strings.Join(undeclared, ", ") + "\n")
		return 1
	}
	return 0
}

func loadCatalog(t *testing.T) *domain.Catalog {
	t.Helper()
	scopes, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	return scopes
}

func TestCommittedSpecIsWhatTheCodeServes(t *testing.T) {
	spec, err := httpapi.ExportSpec(loadCatalog(t))
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err = os.WriteFile(committedSpec, spec, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := os.ReadFile(committedSpec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(committed, spec) {
		t.Fatalf("%s is not what the code serves: run go test ./kagi/identity/httpapi -run TestCommittedSpec -update", committedSpec)
	}
}

func TestEveryCatalogCodeIsDocumented(t *testing.T) {
	spec, err := httpapi.ExportSpec(loadCatalog(t))
	if err != nil {
		t.Fatal(err)
	}
	missing, err := apierr.FindUndocumented(spec, errcodes.ListCatalog()...)
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) > 0 {
		t.Fatalf("codes no operation declares: %v", missing)
	}
}

func TestEveryOperationNamesAtMostOneScope(t *testing.T) {
	spec, err := httpapi.ExportSpec(loadCatalog(t))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Security []map[string][]string `yaml:"security"`
		} `yaml:"paths"`
	}
	if err = yaml.Unmarshal(spec, &doc); err != nil {
		t.Fatal(err)
	}
	for path, item := range doc.Paths {
		for method, op := range item {
			if len(op.Security) != 1 || len(op.Security[0][httpapi.SecurityScheme]) > 1 {
				t.Errorf("%s %s: security = %v", method, path, op.Security)
			}
		}
	}
	if _, err = httpapi.NewRoutePolicy(loadCatalog(t), auth.InstallationSaaS); err != nil {
		t.Fatal(err)
	}
}

// TestEveryRouteOfThePolicyNamesItsOperation keeps the route of the access records: the Kiroku names the action of an
// access after the operationId (ADR 23, ADR 25).
func TestEveryRouteOfThePolicyNamesItsOperation(t *testing.T) {
	policy, err := httpapi.NewRoutePolicy(loadCatalog(t), auth.InstallationSaaS)
	if err != nil {
		t.Fatal(err)
	}
	for _, pattern := range policy.ListPatterns() {
		route, ok := policy.ReadRoute(pattern)
		switch {
		case !ok:
			t.Errorf("%s: unknown to the policy", pattern)
		case route.OperationID == "":
			t.Errorf("%s has no operationId", pattern)
		}
	}
	if route, _ := policy.ReadRoute("GET /v1/users"); route.OperationID != "listUsers" {
		t.Fatalf("GET /v1/users = %+v", route)
	}
}
