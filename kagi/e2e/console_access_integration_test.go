//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

const (
	officeIP   = "203.0.113.41"
	outsideIP  = "198.51.100.41"
	kagiTarget = "urn:kumi:kagi"
)

type problemBody struct {
	Code       string `json:"code"`
	UsersCount int    `json:"users_count"`
}

type kumiClaims struct {
	Scope    string   `json:"scope"`
	AMR      []string `json:"amr"`
	AuthTime int64    `json:"auth_time"`
	KumiMFA  string   `json:"kumi_mfa"`
}

func readKumiClaims(t *testing.T, raw string) kumiClaims {
	t.Helper()
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var claims kumiClaims
	if err = token.UnsafeClaimsWithoutVerification(&claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// consoleSession is a person's grant as the console's BFF keeps it.
type consoleSession struct {
	clientID string
	key      dpopKey
	grant    tokenResponse
}

// refreshFrom renews the grant for Kagi's API as the BFF does, forwarding the browser's IP: the fork trusts the BFF as
// a proxy (trustedProxies).
func (c consoleBFF) refreshFrom(t *testing.T, f startedFork, s consoleSession, browserIP string) tokenResponse {
	t.Helper()
	form := url.Values{
		"grant_type": {"refresh_token"}, "client_id": {s.clientID}, "refresh_token": {s.grant.RefreshToken}, "resource": {kagiTarget},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {signAssertion(t, c.key, buildClientClaims(s.clientID, []string{f.idp, f.idp + tokenPath}, browserIP, 30*time.Second))},
	}
	req, err := http.NewRequest(http.MethodPost, f.idp+tokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", s.key.prove(t, http.MethodPost, f.idp+tokenPath, ""))
	req.Header.Set("X-Forwarded-For", browserIP)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out tokenResponse
	if err = json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("token response %d: %s", resp.StatusCode, raw)
	}
	return out
}

// personAPI is a person's DPoP-bound token for Kagi's API, with its key.
type personAPI struct {
	token string
	key   dpopKey
}

func callKagiAs(t *testing.T, f startedFork, p personAPI, method, path, body string, want int, out any) {
	t.Helper()
	req, err := http.NewRequest(method, f.api+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "DPoP "+p.token)
	req.Header.Set("DPoP", p.key.prove(t, method, f.api+path, p.token))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s = %d %s", method, path, resp.StatusCode, raw)
	}
	if out != nil {
		if err = json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
	}
}

func (c consoleBFF) finishSignIn(t *testing.T, f startedFork, done signInAnswer, p pkce) consoleSession {
	t.Helper()
	clientID, _ := done.body["client_id"].(string)
	code, _ := done.body["code"].(string)
	key := p.key
	grant := c.exchangeCode(t, f, clientID, code, p, key)
	if grant.AccessToken == "" || grant.RefreshToken == "" {
		t.Fatalf("exchange = %+v", grant)
	}
	return consoleSession{clientID: clientID, key: key, grant: grant}
}

// TestConsoleAccessEndToEnd runs ADR 32 against the fork: the tenant's own profiles with the rule against escalation,
// the second factor the tenant turns off, and the IP allowlist at the sign-in, the refresh and client_credentials.
func TestConsoleAccessEndToEnd(t *testing.T) {
	ctx := context.Background()
	bff := startConsoleBFF(t)
	f := startForkWith(t, ctx, forkOptions{env: []string{"KAGI_CONSOLE_JWKS_URI=" + bff.jwks, "trustedProxies=127.0.0.1,::1"}})
	platformToken := waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:tenants:write kagi:users:read")
	waitForLog(t, f, backfilledLine)

	tenant := ids.NewV7()
	provisionTenant(t, f, platformToken, tenant)
	var admin struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	callAPI(t, f.api, platformToken, http.MethodPost, "/v1/tenants/"+tenant.String()+"/admin-apps", `{"name":"first admin"}`, http.StatusCreated, &admin)
	adminToken := waitForToken(t, f.idp, admin.ClientID, admin.ClientSecret,
		"kagi:users:read kagi:users:write kagi:apps:write kagi:profiles:read kagi:profiles:write kagi:policies:read kagi:policies:write kagi:allowlist:read kagi:allowlist:write")

	t.Run("tenant profiles", func(t *testing.T) {
		checkTenantProfiles(t, f, adminToken)
	})

	const anaEmail = "ana.admin@acme.test"
	body := fmt.Sprintf(`{"username":"ana","email":%q,"password":%q,"profiles":["tenant-admin"]}`, anaEmail, userPassword)
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users", body, http.StatusCreated, nil)
	var person personAPI
	t.Run("second factor turned off", func(t *testing.T) {
		person = checkSecondFactorOff(t, f, bff, adminToken, anaEmail)
	})
	t.Run("ip allowlist", func(t *testing.T) {
		checkIPAllowlist(t, f, bff, adminToken, person, admin.ClientID, admin.ClientSecret, anaEmail)
	})
	t.Run("tenant with only kiroku", func(t *testing.T) {
		checkTenantWithoutAProduct(t, f, bff, platformToken, `["kiroku"]`, "bia.byoc@acme.test")
	})
	t.Run("tenant with nothing contracted", func(t *testing.T) {
		checkTenantWithoutAProduct(t, f, bff, platformToken, `[]`, "caio.empty@acme.test")
	})
}

// checkTenantWithoutAProduct signs the admin of a tenant with no product in to the console, as a BYOC customer's in our
// environment (ADR 41 section 7), and reads the Kanri scopes of its own tenant from the token.
func checkTenantWithoutAProduct(t *testing.T, f startedFork, bff consoleBFF, platformToken, products, email string) {
	t.Helper()
	tenant := ids.NewV7()
	callAPI(t, f.api, platformToken, http.MethodPut, "/v1/tenants/"+tenant.String(), `{"status":"active","products":`+products+`,"version":1}`, http.StatusOK, nil)
	var admin struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	callAPI(t, f.api, platformToken, http.MethodPost, "/v1/tenants/"+tenant.String()+"/admin-apps", `{"name":"first admin"}`, http.StatusCreated, &admin)
	adminToken := waitForToken(t, f.idp, admin.ClientID, admin.ClientSecret, "kagi:users:write")
	body := fmt.Sprintf(`{"username":"owner","email":%q,"password":%q,"profiles":["tenant-admin"]}`, email, userPassword)
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users", body, http.StatusCreated, nil)

	session := signInWithTOTP(t, f, bff, email, userPassword)
	kanri := bff.refreshToken(t, f, session.clientID, session.grant.RefreshToken, "urn:kumi:kanri", session.key)
	if kanri.AccessToken == "" {
		t.Fatalf("no token for the Kanri: %+v", kanri)
	}
	if scopes := strings.Fields(readKumiClaims(t, kanri.AccessToken).Scope); !slices.Contains(scopes, "kanri:tenant:read") {
		t.Fatalf("scopes = %v", scopes)
	}
}

func checkTenantProfiles(t *testing.T, f startedFork, adminToken string) {
	t.Helper()
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/profiles", `{"name":"ledger-ops","scopes":["kura:ledgers:read","kura:accounts:read"]}`, http.StatusCreated, nil)
	var problem problemBody
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/profiles", `{"name":"events","scopes":["nagare:events:read"]}`, http.StatusForbidden, &problem)
	if problem.Code != "KUMI-0003" {
		t.Fatalf("a product the tenant did not contract = %s", problem.Code)
	}
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/profiles", `{"name":"tenant","scopes":["kanri:tenant:read"]}`, http.StatusBadRequest, &problem)
	if problem.Code != "KUMI-0001" {
		t.Fatalf("a profile with the baseline = %s", problem.Code)
	}

	var limited struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/apps", `{"name":"profiler","scopes":["kagi:profiles:write"]}`, http.StatusCreated, &limited)
	limitedToken := issueToken(t, f.idp, limited.ClientID, limited.ClientSecret, "kagi:profiles:write")
	callAPI(t, f.api, limitedToken, http.MethodPost, "/v1/profiles", `{"name":"payer","scopes":["kura:transactions:write"]}`, http.StatusForbidden, &problem)
	if problem.Code != "KAGI-0011" {
		t.Fatalf("a scope the caller does not hold = %s", problem.Code)
	}
	callAPI(t, f.api, limitedToken, http.MethodPost, "/v1/apps", `{"name":"escalated","scopes":["kura:transactions:write"]}`, http.StatusForbidden, nil)

	var bia struct {
		UserID string `json:"user_id"`
	}
	body := fmt.Sprintf(`{"username":"bia","email":"bia@acme.test","password":%q,"profiles":["ledger-ops"]}`, userPassword)
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users", body, http.StatusCreated, &bia)
	callAPI(t, f.api, adminToken, http.MethodPut, "/v1/profiles/ledger-ops", `{"scopes":["kura:accounts:read"]}`, http.StatusOK, nil)
	var user struct {
		EffectiveScopes []string `json:"effective_scopes"`
	}
	callAPI(t, f.api, adminToken, http.MethodGet, "/v1/users/"+bia.UserID, "", http.StatusOK, &user)
	if !slices.Equal(user.EffectiveScopes, []string{"kanri:tenant:read", "kura:accounts:read"}) {
		t.Fatalf("the profile change did not reach its people: %v", user.EffectiveScopes)
	}
	var list struct {
		Data []struct {
			Name       string `json:"name"`
			Kind       string `json:"kind"`
			UsersCount int    `json:"users_count"`
		} `json:"data"`
	}
	callAPI(t, f.api, adminToken, http.MethodGet, "/v1/profiles", "", http.StatusOK, &list)
	kinds := map[string]string{}
	for _, p := range list.Data {
		kinds[p.Name] = p.Kind
		if p.Name == "ledger-ops" && p.UsersCount != 1 {
			t.Fatalf("users_count = %d", p.UsersCount)
		}
	}
	if kinds["ledger-ops"] != "custom" || kinds["viewer"] != "system" || kinds["platform-operator"] != "" {
		t.Fatalf("profiles = %v", kinds)
	}
	callAPI(t, f.api, adminToken, http.MethodDelete, "/v1/profiles/ledger-ops", "", http.StatusConflict, &problem)
	if problem.Code != "KAGI-0022" || problem.UsersCount != 1 {
		t.Fatalf("delete in use = %+v", problem)
	}
}

// checkSecondFactorOff answers a token of the person for Kagi's API, issued with the second factor off.
func checkSecondFactorOff(t *testing.T, f startedFork, bff consoleBFF, adminToken, email string) personAPI {
	t.Helper()
	var problem problemBody
	callAPI(t, f.api, adminToken, http.MethodPut, "/v1/mfa-policy", `{"mfa":"optional"}`, http.StatusForbidden, &problem)
	if problem.Code != "KAGI-0012" {
		t.Fatalf("an app turns the second factor off = %s", problem.Code)
	}

	p := newPKCE()
	step := bff.startSignIn(t, f, officeIP, email, userPassword, p).expect(t, http.StatusOK, "")
	if step.body["next"] != "mfa_setup" {
		t.Fatalf("step = %s", step.raw)
	}
	token := step.body["flow_token"]
	setup := bff.signIn(t, f, "mfa/setup", officeIP, map[string]any{"flow_token": token, "type": "app"}).expect(t, http.StatusOK, "")
	secret, _ := setup.body["secret"].(string)
	done := bff.signIn(t, f, "mfa/confirm", officeIP, map[string]any{"flow_token": token, "passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, "")
	session := bff.finishSignIn(t, f, done, p)
	withMFA := bff.refreshFrom(t, f, session, officeIP)
	if withMFA.AccessToken == "" {
		t.Fatalf("refresh for Kagi = %+v", withMFA)
	}
	callKagiAs(t, f, personAPI{token: withMFA.AccessToken, key: session.key}, http.MethodPut, "/v1/mfa-policy", `{"mfa":"optional"}`, http.StatusOK, nil)

	p = newPKCE()
	done = bff.startSignIn(t, f, officeIP, email, userPassword, p).expect(t, http.StatusOK, "")
	if done.body["next"] != "done" || done.body["flow_token"] != nil || done.body["code"] == nil {
		t.Fatalf("an enrolled person is asked the code with the second factor off: %s", done.raw)
	}
	session = bff.finishSignIn(t, f, done, p)
	claims := readKumiClaims(t, session.grant.AccessToken)
	if !slices.Equal(claims.AMR, []string{"pwd"}) || claims.KumiMFA != "optional" {
		t.Fatalf("amr = %v, kumi_mfa = %q", claims.AMR, claims.KumiMFA)
	}
	if !strings.Contains(claims.Scope, "kura:transactions:write") {
		t.Fatalf("money scopes left the token of a tenant without the second factor: %q", claims.Scope)
	}
	forKagi := bff.refreshFrom(t, f, session, officeIP)
	if forKagi.AccessToken == "" || readKumiClaims(t, forKagi.AccessToken).KumiMFA != "optional" {
		t.Fatalf("refresh = %+v", forKagi)
	}
	var policy struct {
		MFA string `json:"mfa"`
	}
	person := personAPI{token: forKagi.AccessToken, key: session.key}
	callKagiAs(t, f, person, http.MethodGet, "/v1/mfa-policy", "", http.StatusOK, &policy)
	if policy.MFA != "optional" {
		t.Fatalf("policy = %s", policy.MFA)
	}
	return person
}

func checkIPAllowlist(t *testing.T, f startedFork, bff consoleBFF, adminToken string, person personAPI, adminID, adminSecret, email string) {
	t.Helper()
	console := `{"cidr":"203.0.113.0/24","label":"office","key":"console"}`
	var problem problemBody
	callAPI(t, f.api, adminToken, http.MethodPut, "/v1/ip-allowlist", `{"entries":[`+console+`,{"cidr":"192.0.2.0/24","key":"api"}]}`, http.StatusConflict, &problem)
	if problem.Code != "KAGI-0025" {
		t.Fatalf("an app locking itself out = %s", problem.Code)
	}
	callAPI(t, f.api, adminToken, http.MethodPut, "/v1/ip-allowlist",
		`{"entries":[`+console+`,{"cidr":"127.0.0.0/8","key":"api"},{"cidr":"::1/128","key":"api"}]}`, http.StatusOK, nil)

	p := newPKCE()
	bff.startSignIn(t, f, outsideIP, email, userPassword, p).expect(t, http.StatusForbidden, "KAGI-0024")
	done := bff.startSignIn(t, f, officeIP, email, userPassword, p).expect(t, http.StatusOK, "")
	session := bff.finishSignIn(t, f, done, p)
	if refused := bff.refreshFrom(t, f, session, outsideIP); refused.Error != "unauthorized_client" {
		t.Fatalf("refresh from outside the allowlist = %+v", refused)
	}
	if renewed := bff.refreshFrom(t, f, session, officeIP); renewed.AccessToken == "" {
		t.Fatalf("refresh from the office = %+v", renewed)
	}

	issueToken(t, f.idp, adminID, adminSecret, "kagi:users:read")
	callKagiAs(t, f, person, http.MethodPut, "/v1/ip-allowlist", `{"entries":[`+console+`,{"cidr":"192.0.2.0/24","key":"api"}]}`, http.StatusOK, nil)
	status, body := requestToken(t, f.idp, adminID, adminSecret, "kagi:users:read")
	if status == http.StatusOK || !strings.Contains(body, "unauthorized_client") {
		t.Fatalf("client_credentials from outside the api allowlist = %d %s", status, body)
	}
}
