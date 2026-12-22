//go:build integration

package e2e

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/revocation"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// TestServicesAndCallersEndToEnd follows ADR 42: every token says who it was issued to, the Kanri proves itself by its
// keys or by its secret and is the same service:kanri, no other app becomes a service, and one that leaves the
// configuration stops at the next start.
func TestServicesAndCallersEndToEnd(t *testing.T) {
	ctx := context.Background()
	bff := startConsoleBFF(t)
	kanri := startConsoleBFF(t)
	f := startForkWith(t, ctx, forkOptions{env: append(resetEnv("env"),
		"KAGI_CONSOLE_JWKS_URI="+bff.jwks, "KAGI_SERVICES=kanri="+kanri.jwks,
	)})

	const scope = "kagi:tenants:apply"
	kanriID := f.platform.String() + ".kanri"
	bySecret := issueKanriToken(t, f)
	byKeys := kanri.issueServiceToken(t, f, kanriID, scope)
	platformApp := waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:users:read")
	for name, tc := range map[string]struct{ token, want string }{
		"the Kanri by its secret": {bySecret, "service:kanri"},
		"the Kanri by its keys":   {byKeys.AccessToken, "service:kanri"},
		"an app of the platform":  {platformApp, "app"},
	} {
		if got := readKumiClaims(t, tc.token).Caller; got != tc.want {
			t.Errorf("%s calls as %q, want %q", name, got, tc.want)
		}
	}

	tenant := ids.NewV7()
	callAPI(t, f.api, byKeys.AccessToken, http.MethodPut, "/v1/tenants/"+tenant.String(), `{"status":"active","products":["kura"],"version":1}`, http.StatusOK, nil)
	person := enterFirstAdmin(t, f, bff, enterOperator(t, f, bff), tenant)
	if got := readKumiClaims(t, person.token).Caller; got != "person" {
		t.Errorf("the admin of a customer calls as %q", got)
	}
	customerApp := createAdminApp(t, f, person)
	if got := readKumiClaims(t, issueToken(t, f.idp, customerApp.ClientID, customerApp.ClientSecret, "kagi:users:read")).Caller; got != "app" {
		t.Errorf("the app of a customer calls as %q", got)
	}
	if out := bff.issueServiceToken(t, f, kanriID, scope); out.AccessToken != "" {
		t.Fatal("the keys of another client signed the Kanri in")
	}

	execEngineSQL(t, f, `UPDATE application SET token_attributes = $1 WHERE client_id = $2`,
		`[{"name":"kumi_caller","category":"Static Value","value":"operator","type":"String"}]`, customerApp.ClientID)
	if got := readKumiClaims(t, issueToken(t, f.idp, customerApp.ClientID, customerApp.ClientSecret, "kagi:users:read")).Caller; got != "app" {
		t.Errorf("an attribute of the app replaced the caller: %q", got)
	}
}

// TestAServiceOutOfTheConfigurationStops restarts the fork without the Kanri. The same start ends the temporary password
// the platform had issued to a person before the invitations.
func TestAServiceOutOfTheConfigurationStops(t *testing.T) {
	ctx := context.Background()
	f := startForkWith(t, ctx, forkOptions{})
	issueKanriToken(t, f)
	tenant := ids.NewV7()
	provisionTenant(t, f, tenant)
	admin := seedAdminApp(t, f, tenant)
	adminToken := waitForToken(t, f.idp, admin.ClientID, admin.ClientSecret, "kagi:users:write")
	for _, username := range []string{"by-platform", "by-tenant"} {
		callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users", `{"username":"`+username+`","email":"`+username+`@acme.test"}`, http.StatusCreated, nil)
	}
	execEngineSQL(t, f, `UPDATE kumi_identity.initial_credentials SET issued_by_tenant = $1
		WHERE user_id::text = (SELECT id FROM "user" WHERE name = 'by-platform')`, f.platform.String())
	f.restart(t, "KAGI_KANRI_SECRET=")
	deadline := time.Now().Add(2 * time.Minute)
	for {
		status, body := tryToken(f.idp, f.platform.String()+".kanri", kanriSecret, "kagi:tenants:apply")
		if status != 0 && readAccessToken(status, body) == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the Kanri still signs in: %d %s", status, body)
		}
		time.Sleep(time.Second)
	}
	checkPublished(t, f, revocation.DefaultTopic, revocation.EventType, f.platform)
	const people = `SELECT string_agg(name, ',' ORDER BY name) FROM "user" WHERE name LIKE 'by-%'`
	for got := ""; got != "by-tenant"; time.Sleep(time.Second) {
		if got = queryEngineSQL(t, f, people); time.Now().After(deadline) {
			t.Fatalf("people after the start = %s", got)
		}
	}
}

// issueServiceToken signs in as a service, with its own keys and no secret.
func (c consoleBFF) issueServiceToken(t *testing.T, f startedFork, clientID, scope string) tokenResponse {
	t.Helper()
	return postToken(t, f.idp, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {clientID}, "scope": {scope},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {signAssertion(t, c.key, buildClientClaims(clientID, []string{f.idp}, "", time.Minute))},
	}, "")
}
