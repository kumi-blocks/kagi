package httpapi_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"go.yaml.in/yaml/v3"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/httpapi"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

// stepUpBodies is a valid body of every write of a step_up scope: a new one that is not here fails the test.
var stepUpBodies = map[string]string{
	"createUser":              `{"username":"bia","email":"bia@acme.test","password":"correct horse battery"}`,
	"updateUserAccess":        `{"profiles":[],"scopes":[]}`,
	"updateUserBreakGlass":    `{"break_glass":true}`,
	"unlinkFederatedIdentity": "",
	"resetUserMfa":            "",
	"createApp":               `{"name":"erp","scopes":[]}`,
	"replaceAppScopes":        `{"scopes":[]}`,
	"deleteApp":               "",
	"createProfile":           `{"name":"night","scopes":["kura:ledgers:read"]}`,
	"replaceProfile":          `{"scopes":["kura:ledgers:read"]}`,
	"deleteProfile":           "",
	"createIdentityProvider":  `{"name":"other","type":"google","client_id":"c","client_secret":"s"}`,
	"replaceIdentityProvider": `{"name":"corp","type":"google","client_id":"c"}`,
	"deleteIdentityProvider":  "",
	"claimIdentityDomain":     `{"domain":"acme.com"}`,
	"verifyIdentityDomain":    "",
	"deleteIdentityDomain":    "",
	"updatePasswordRecovery":  `{"enabled":false}`,
	"updateSystemSettings":    `{"time_zone":"Europe/Lisbon"}`,
	"updateMfaPolicy":         `{"mfa":"optional"}`,
	"updateSignInPolicy":      `{"sso":"optional"}`,
	"updatePasswordPolicy": `{"min_length":14,"require_mixed_case_and_digit":false,"require_special":false,` +
		`"forbid_repeated_characters":false,"max_age_days":0}`,
	"replaceIpAllowlist":       `{"entries":[]}`,
	"updateBranding":           `{"display_name":"Acme"}`,
	"replaceBrandingLogo":      "image",
	"deleteBrandingLogo":       "",
	"createOnboardingPerson":   `{"username":"bia","email":"bia@acme.test","profile":"tenant-admin"}`,
	"reissueTemporaryPassword": "",
	"cancelOnboarding":         "",
	"rotateSigningKey":         "",
}

type markedOperation struct {
	id, method, path string
	scope            domain.ScopeEntry
}

func listStepUpWrites(t *testing.T, catalog *domain.Catalog) []markedOperation {
	t.Helper()
	spec, err := httpapi.ExportSpec()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			ID       string                `yaml:"operationId"`
			Surface  string                `yaml:"x-kumi-surface"`
			Security []map[string][]string `yaml:"security"`
		} `yaml:"paths"`
	}
	if err = yaml.Unmarshal(spec, &doc); err != nil {
		t.Fatal(err)
	}
	missing := ids.NewV7().String()
	fill := strings.NewReplacer("{user_id}", missing, "{app_id}", missing, "{tenant_id}", identitytest.TenantID.String(),
		"{provider_name}", "corp", "{profile_name}", "ops", "{domain}", "acme.com", "{variant}", "dark")
	var operations []markedOperation
	for path, item := range doc.Paths {
		for method, op := range item {
			scopes := op.Security[0][httpapi.SecurityScheme]
			if op.Surface != "write" || len(scopes) == 0 {
				continue
			}
			if scope, _ := catalog.FindScope(scopes[0]); scope.StepUp {
				operations = append(operations, markedOperation{id: op.ID, method: strings.ToUpper(method), path: fill.Replace(path), scope: scope})
			}
		}
	}
	return operations
}

// TestEveryWriteOfAStepUpScopeChecksTheSecondFactor is Kagi's conformance test of ADR 40: a mark the API ignores does not
// pass. A person without the second factor is refused, and an app and a person of a tenant that turned it off pass
// this check, except where the route takes only who proves it: the onboarding (ADR 29) and turning it off (ADR 32).
func TestEveryWriteOfAStepUpScopeChecksTheSecondFactor(t *testing.T) {
	catalog := identitytest.NewEnv().Deps.Catalog
	operations := listStepUpWrites(t, catalog)
	if len(operations) != len(stepUpBodies) {
		t.Errorf("%d writes of step_up scopes, %d bodies", len(operations), len(stepUpBodies))
	}
	for _, op := range operations {
		t.Run(op.id, func(t *testing.T) {
			body, ok := stepUpBodies[op.id]
			if !ok {
				t.Fatalf("no body for %s %s", op.method, op.path)
			}
			tenantID, person := identitytest.TenantID, adminSubject
			if op.scope.PlatformOnly {
				tenantID, person = identitytest.PlatformID, operatorSubject
			}
			appID := map[string]any{"sub": tenantID.String() + ".erp", "client_id": tenantID.String() + ".erp"}

			s := newServer(t)
			s.env.Directory.Profiles[identitytest.TenantID] = map[string]domain.TenantProfile{"ops": {Name: "ops", Scopes: []string{"kura:ledgers:read"}}}
			s.call(op.method, op.path, body, s.sign(tenantID, person, op.scope.Name)).expect(t, http.StatusForbidden, "KAGI-0012")

			onlyWithMFA := op.scope.Name == "kagi:tenants:onboard"
			app := s.call(op.method, op.path, body, s.signWith(tenantID, person, appID, op.scope.Name))
			if refused := app.body["code"] == "KAGI-0012"; refused != (onlyWithMFA || op.id == "updateMfaPolicy") {
				t.Errorf("an app: %d %v", app.status, app.body)
			}
			s.env.Directory.MFAPolicies[tenantID] = domain.MFAPolicyOptional
			optional := s.call(op.method, op.path, body, s.sign(tenantID, person, op.scope.Name))
			if refused := optional.body["code"] == "KAGI-0012"; refused != onlyWithMFA {
				t.Errorf("a person of a tenant with the second factor off: %d %v", optional.status, optional.body)
			}
		})
	}
}
