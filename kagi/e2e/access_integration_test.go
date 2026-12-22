//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// TestStoredGrantsFollowTheScopes runs ADR 42 rule 7 on the fork's binary over grants written before the scopes said who
// takes them: the next token has only what its caller may hold, the start renames and removes what is stored, and a
// client learns nothing about the token of another tenant.
func TestStoredGrantsFollowTheScopes(t *testing.T) {
	ctx := context.Background()
	bff := startConsoleBFF(t)
	f := startForkWith(t, ctx, forkOptions{env: append(resetEnv("env"), "KAGI_CONSOLE_JWKS_URI="+bff.jwks)})
	waitForLog(t, f, backfilledLine)
	tenant, neighbour := ids.NewV7(), ids.NewV7()
	provisionTenant(t, f, tenant)
	provisionTenant(t, f, neighbour)
	app, other := seedAdminApp(t, f, tenant), seedAdminApp(t, f, neighbour)

	const readAppScopes = `SELECT string_agg(s->>'name', ' ' ORDER BY s->>'name') FROM application, jsonb_array_elements(scopes::jsonb) s WHERE client_id = `
	execEngineSQL(t, f, `UPDATE application SET scopes = $1 WHERE client_id = $2`,
		`[{"name":"kagi:idps:write"},{"name":"kagi:tenants:write"},{"name":"kagi:users:read"}]`, app.ClientID)
	token := issueToken(t, f.idp, app.ClientID, app.ClientSecret, "kagi:idps:write kagi:tenants:write kagi:users:read")
	if got := readKumiClaims(t, token).Scope; got != "kagi:users:read" {
		t.Fatalf("the token of an app has %q", got)
	}

	if !introspect(t, f, app, token) {
		t.Error("the tenant of the token reads it as inactive")
	}
	if introspect(t, f, other, token) {
		t.Error("another tenant reads the token")
	}

	execEngineSQL(t, f, `UPDATE "user" SET extra_scopes = $1 WHERE owner = $2 AND name = $3`,
		`["kagi:tenants:onboard","kagi:tenants:write"]`, f.platform.String(), bootstrapAdmin)
	f.restart(t)
	for query, want := range map[string]string{
		readAppScopes + `'` + app.ClientID + `'`: "kagi:users:read",
		`SELECT extra_scopes FROM "user" WHERE owner = '` + f.platform.String() + `' AND name = '` + bootstrapAdmin + `'`: `["kagi:domains:release","kagi:tenants:invite"]`,
	} {
		waitForStored(t, f, query, want)
	}
	operator := enterOperator(t, f, bff)
	scopes := strings.Fields(readKumiClaims(t, operator.token).Scope)
	if !slices.Contains(scopes, "kagi:tenants:invite") || slices.Contains(scopes, "kagi:tenants:apply") {
		t.Fatalf("the operator holds %v", scopes)
	}
}

func waitForStored(t *testing.T, f startedFork, query, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for got := queryEngineSQL(t, f, query); got != want; got = queryEngineSQL(t, f, query) {
		if time.Now().After(deadline) {
			t.Fatalf("%s = %s, want %s", query, got, want)
		}
		time.Sleep(time.Second)
	}
}

func introspect(t *testing.T, f startedFork, client appCredentials, token string) bool {
	t.Helper()
	resp, err := http.PostForm(f.idp+"/api/login/oauth/introspect", url.Values{
		"client_id": {client.ClientID}, "client_secret": {client.ClientSecret}, "token": {token}, "token_type_hint": {"access_token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var answer struct {
		Active bool   `json:"active"`
		Sub    string `json:"sub"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatal(err)
	}
	if !answer.Active && answer.Sub != "" {
		t.Errorf("an inactive answer names %q", answer.Sub)
	}
	return answer.Active
}
