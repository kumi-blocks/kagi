//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// TestTheTokenEndpointKeepsOnlyKumisGrants runs the answer of ADR 31 on the fork's binary: the token endpoint issues
// only by authorization_code with PKCE, refresh_token and client_credentials, every other grant answers
// unsupported_grant_type without writing a token, a code without a PKCE challenge is refused, and the discovery
// lists only what is left.
func TestTheTokenEndpointKeepsOnlyKumisGrants(t *testing.T) {
	ctx := context.Background()
	f := startForkWith(t, ctx, forkOptions{})
	platformToken := waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:tenants:write")
	tenant := ids.NewV7()
	provisionTenant(t, f, platformToken, tenant)
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	callAPI(t, f.api, platformToken, http.MethodPost, "/v1/tenants/"+tenant.String()+"/admin-apps", `{"name":"grants"}`, http.StatusCreated, &app)
	accessToken := issueToken(t, f.idp, app.ClientID, app.ClientSecret, "kagi:users:read")
	appName := queryEngineSQL(t, f, "select name from application where client_id = '"+app.ClientID+"'")
	tokensWhere := "application = '" + appName + "'"
	tokensBefore := countTokens(t, f, tokensWhere)

	refused := map[string]url.Values{
		"password": {"username": {"root"}, "password": {bootstrapPass}},
		"token":    {"username": {"root"}, "password": {bootstrapPass}},
		"id_token": {"username": {"root"}, "password": {bootstrapPass}, "nonce": {"n"}},
		"implicit": {},
		"device":   {},
		"anything": {},
		"urn:ietf:params:oauth:grant-type:token-exchange": {
			"subject_token": {accessToken}, "subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		},
		"urn:ietf:params:oauth:grant-type:jwt-bearer":           {"assertion": {accessToken}},
		"urn:ietf:params:oauth:grant-type:device_code":          {"device_code": {"x"}},
		"urn:ietf:params:oauth:grant-type:saml2-bearer":         {"assertion": {"x"}},
		"urn:casdoor:params:oauth:grant-type:verification-code": {"username": {"a@acme.test"}, "code": {"123456"}},
	}
	for grantType, extra := range refused {
		form := url.Values{"grant_type": {grantType}, "client_id": {app.ClientID}, "client_secret": {app.ClientSecret}, "scope": {"kagi:users:read"}}
		for k, v := range extra {
			form[k] = v
		}
		status, out := postTokenForm(t, f.idp, form)
		if status != http.StatusBadRequest || out.Error != "unsupported_grant_type" || out.AccessToken != "" {
			t.Fatalf("grant %s = %d %+v", grantType, status, out)
		}
	}
	if after := countTokens(t, f, tokensWhere); after != tokensBefore {
		t.Fatalf("a refused grant wrote a token: %s rows, %s before", after, tokensBefore)
	}

	execEngineSQL(t, f, `insert into token (owner, name, created_time, application, organization, "user", code, access_token,
		code_challenge, code_is_used, code_expire_in, resource) values ('admin', $1, '', $2, $3, $2, $4, 'x', '', false, $5, '')`,
		"e2e-no-pkce", appName, tenant.String(), "e2e-code-without-pkce", time.Now().Add(time.Minute).Unix())
	status, out := postTokenForm(t, f.idp, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {app.ClientID}, "client_secret": {app.ClientSecret}, "code": {"e2e-code-without-pkce"},
	})
	if status != http.StatusBadRequest || out.Error != "invalid_grant" || !strings.Contains(out.Description, "PKCE") {
		t.Fatalf("a code without a PKCE challenge = %d %+v", status, out)
	}

	discovery := readDiscovery(t, f)
	if !slices.Equal(discovery.GrantTypes, []string{"authorization_code", "client_credentials", "refresh_token"}) {
		t.Fatalf("grant_types_supported = %v", discovery.GrantTypes)
	}
	if !slices.Equal(discovery.ResponseTypes, []string{"code"}) || slices.Contains(discovery.ResponseModes, "fragment") {
		t.Fatalf("response types %v, modes %v", discovery.ResponseTypes, discovery.ResponseModes)
	}
	if !slices.Equal(discovery.CodeChallengeMethods, []string{"S256"}) {
		t.Fatalf("code_challenge_methods_supported = %v", discovery.CodeChallengeMethods)
	}
	if discovery.Authorization != nil || discovery.EndSession != nil {
		t.Fatal("discovery advertises an authorization or end session endpoint, which the engine does not serve")
	}
}

func postTokenForm(t *testing.T, idp string, form url.Values) (int, tokenResponse) {
	t.Helper()
	resp, err := http.PostForm(idp+tokenPath, form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out tokenResponse
	if err = json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("token response %d: %s", resp.StatusCode, raw)
	}
	return resp.StatusCode, out
}

type openIDConfiguration struct {
	GrantTypes           []string `json:"grant_types_supported"`
	ResponseTypes        []string `json:"response_types_supported"`
	ResponseModes        []string `json:"response_modes_supported"`
	CodeChallengeMethods []string `json:"code_challenge_methods_supported"`
	Authorization        *string  `json:"authorization_endpoint"`
	EndSession           *string  `json:"end_session_endpoint"`
}

func readDiscovery(t *testing.T, f startedFork) openIDConfiguration {
	t.Helper()
	resp, err := http.Get(f.idp + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out openIDConfiguration
	if err = json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery %d: %v", resp.StatusCode, err)
	}
	return out
}
