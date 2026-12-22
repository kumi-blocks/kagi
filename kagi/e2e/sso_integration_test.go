//go:build integration

package e2e

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/dns/dnstest"
)

const (
	consoleSSOCallback = "https://console.kumi.test/bff/sso/callback"
	ssoDomain          = "acme-sso.test"
	ssoClientID        = "kumi-console"
	ssoClientSecret    = "federation-secret"
	ssoIP              = "198.51.100.70"
	ssoKeyID           = "idp-e2e"
)

// testIdP is the tenant's OpenID provider: it signs id tokens with its own key, answers the authorization request at
// once for the person the test puts in next, and redeems each code once with the PKCE verifier and the client secret.
type testIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	next   map[string]any
	codes  map[string]idpGrant
	tokens map[string]string
}

type idpGrant struct {
	claims                        map[string]any
	nonce, challenge, redirectURI string
}

func startTestIdP(t *testing.T) *testIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &testIdP{key: key, codes: map[string]idpGrant{}, tokens: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": p.server.URL, "authorization_endpoint": p.server.URL + "/authorize", "token_endpoint": p.server.URL + "/token",
			"userinfo_endpoint": p.server.URL + "/userinfo", "jwks_uri": p.server.URL + "/jwks",
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: ssoKeyID, Algorithm: string(jose.RS256), Use: "sig"}}})
	})
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /userinfo", p.userinfo)
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

// signInAs puts the claims of the next authorization request.
func (p *testIdP) signInAs(subject, email string, verified bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next = map[string]any{"sub": subject, "email": email, "email_verified": verified}
}

func (p *testIdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != ssoClientID || q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	code := ids.NewV7().String()
	p.codes[code] = idpGrant{claims: p.next, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri")}
	p.mu.Unlock()
	back, _ := url.Parse(q.Get("redirect_uri"))
	back.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (p *testIdP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	p.mu.Lock()
	grant, found := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !found || id != ssoClientID || secret != ssoClientSecret || base64.RawURLEncoding.EncodeToString(sum[:]) != grant.challenge ||
		r.PostForm.Get("redirect_uri") != grant.redirectURI {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	now := time.Now()
	claims := map[string]any{"iss": p.server.URL, "aud": ssoClientID, "nonce": grant.nonce, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
	for k, v := range grant.claims {
		claims[k] = v
	}
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: p.key, KeyID: ssoKeyID}}, nil)
	idToken, _ := jwt.Signed(signer).Claims(claims).Serialize()
	access := ids.NewV7().String()
	p.mu.Lock()
	p.tokens[access], _ = grant.claims["sub"].(string)
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 300, "id_token": idToken})
}

func (p *testIdP) userinfo(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	subject := p.tokens[r.Header.Get("Authorization")[len("Bearer "):]]
	p.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]string{"sub": subject})
}

// follow is the browser at the provider: it takes the authorization request and answers the code and the state the
// provider sends to the console's callback.
func (p *testIdP) follow(t *testing.T, authorizeURL string) (string, string) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(authorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize = %d %v", resp.StatusCode, err)
	}
	if back.Scheme+"://"+back.Host+back.Path != consoleSSOCallback {
		t.Fatalf("the provider sends the browser to %s", back)
	}
	return back.Query().Get("code"), back.Query().Get("state")
}

// ssoSignIn runs the BFF's part of a sign-in through the provider and answers the finish.
func (c consoleBFF) ssoSignIn(t *testing.T, f startedFork, provider *testIdP, email string, p pkce) signInAnswer {
	t.Helper()
	return c.ssoSignInWith(t, f, provider, map[string]any{
		"email": email, "code_challenge": p.challenge, "nonce": "e2e-nonce", "dpop_jkt": p.key.jkt,
	})
}

func (c consoleBFF) ssoSignInWith(t *testing.T, f startedFork, provider *testIdP, body map[string]any) signInAnswer {
	t.Helper()
	start := c.signIn(t, f, "sso/start", ssoIP, body).expect(t, http.StatusOK, "")
	authorizeURL, _ := start.body["authorize_url"].(string)
	code, state := provider.follow(t, authorizeURL)
	if state != start.body["state"] {
		t.Fatalf("state %q, start %s", state, start.raw)
	}
	return c.signIn(t, f, "sso/finish", ssoIP, map[string]any{"flow_token": start.body["flow_token"], "state": state, "code": code})
}

func (c consoleBFF) enrolTOTP(t *testing.T, f startedFork, step signInAnswer) (signInAnswer, string) {
	t.Helper()
	if step.body["next"] != "mfa_setup" {
		t.Fatalf("step = %s", step.raw)
	}
	flow := step.body["flow_token"]
	setup := c.signIn(t, f, "mfa/setup", ssoIP, map[string]any{"flow_token": flow, "type": "app"}).expect(t, http.StatusOK, "")
	secret, _ := setup.body["secret"].(string)
	return c.signIn(t, f, "mfa/confirm", ssoIP, map[string]any{"flow_token": flow, "passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, ""), secret
}

func (c consoleBFF) verifyTOTP(t *testing.T, f startedFork, step signInAnswer, secret string) signInAnswer {
	t.Helper()
	if step.body["next"] != "mfa" {
		t.Fatalf("step = %s", step.raw)
	}
	return c.signIn(t, f, "mfa/verify", ssoIP, map[string]any{"flow_token": step.body["flow_token"], "passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, "")
}

// TestConsoleSSOSignInEndToEnd runs ADR 34 phases C1 and C2 on the fork's binary with an OpenID provider of the test:
// only invited people sign in, the subject links once and survives an email changed at the provider, the second
// factor follows the tenant's policy, the code is bound to the console's DPoP key, and SSO required leaves the
// password and the recovery to the emergency access.
func TestConsoleSSOSignInEndToEnd(t *testing.T) {
	ctx := context.Background()
	bff := startConsoleBFF(t)
	provider := startTestIdP(t)
	dnsServer := dnstest.Start(t)
	f := startForkWith(t, ctx, forkOptions{env: append(resetEnv("env"),
		"KAGI_CONSOLE_JWKS_URI="+bff.jwks, "KAGI_DNS_SERVER="+dnsServer.Addr, "trustedProxies=127.0.0.1,::1",
	)})
	platformToken := waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:tenants:write kagi:users:read")
	waitForLog(t, f, backfilledLine)

	tenant := ids.NewV7()
	provisionTenant(t, f, platformToken, tenant)
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	callAPI(t, f.api, platformToken, http.MethodPost, "/v1/tenants/"+tenant.String()+"/admin-apps", `{"name":"sso admin"}`, http.StatusCreated, &app)
	adminToken := waitForToken(t, f.idp, app.ClientID, app.ClientSecret,
		"kagi:idps:read kagi:idps:write kagi:users:read kagi:users:write kagi:policies:read kagi:policies:write kagi:audit:read")

	var claim identityDomain
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/identity-domains", `{"domain":"`+ssoDomain+`"}`, http.StatusCreated, &claim)
	dnsServer.SetTXT(claim.TXTName, claim.TXTValue)
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/identity-domains/"+ssoDomain+"/verify", "", http.StatusOK, nil)
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/identity-providers",
		`{"name":"corp-sso","type":"oidc","issuer":"`+provider.server.URL+`","client_id":"`+ssoClientID+`","client_secret":"`+ssoClientSecret+`"}`, http.StatusCreated, nil)

	anaEmail, rootEmail, carlEmail := "ana@"+ssoDomain, "root@"+ssoDomain, "carl@"+ssoDomain
	var ana struct {
		UserID            string `json:"user_id"`
		TemporaryPassword string `json:"temporary_password"`
	}
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users",
		`{"username":"ana","email":"`+anaEmail+`","initial_credential":"sso","profiles":["auditor"]}`, http.StatusCreated, &ana)
	if ana.TemporaryPassword != "" {
		t.Fatal("an sso person got a temporary password")
	}
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users",
		`{"username":"other","email":"other@elsewhere.test","initial_credential":"sso"}`, http.StatusBadRequest, nil)
	var root struct {
		UserID string `json:"user_id"`
	}
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users",
		fmt.Sprintf(`{"username":"root","email":%q,"password":%q,"profiles":["tenant-admin"]}`, rootEmail, userPassword), http.StatusCreated, &root)
	createPerson(t, f, adminToken, "carl", carlEmail)

	t.Run("discover answers the provider of the domain", func(t *testing.T) {
		options := bff.signIn(t, f, "discover", ssoIP, map[string]any{"email": anaEmail}).expect(t, http.StatusOK, "")
		sso, _ := options.body["sso"].(map[string]any)
		if sso["id"] != "corp-sso" || options.body["password"] != true {
			t.Fatalf("discover = %s", options.raw)
		}
		bff.signIn(t, f, "sso/start", ssoIP, map[string]any{
			"email": "ana@elsewhere.test", "code_challenge": newPKCE().challenge, "nonce": "n", "dpop_jkt": newPKCE().key.jkt,
		}).expect(t, http.StatusConflict, "KAGI-0043")
	})

	var anaSecret string
	t.Run("an invited person signs in through the provider and then the second factor", func(t *testing.T) {
		p := newPKCE()
		provider.signInAs("sub-ana", anaEmail, true)
		step := bff.ssoSignIn(t, f, provider, anaEmail, p).expect(t, http.StatusOK, "")
		var done signInAnswer
		done, anaSecret = bff.enrolTOTP(t, f, step)
		clientID, code := done.body["client_id"].(string), done.body["code"].(string)
		if other := bff.exchangeCode(t, f, clientID, code, p, newDPoPKey(t)); other.AccessToken != "" || other.Error != "invalid_dpop_proof" {
			t.Fatalf("a proof of another key redeemed the code: %+v", other)
		}
		session := bff.finishSignIn(t, f, done, p)
		if amr := readKumiClaims(t, session.grant.AccessToken).AMR; !slices.Equal(amr, []string{"fed", "otp", "mfa"}) {
			t.Fatalf("amr = %v", amr)
		}
	})
	t.Run("a person who was not invited is refused", func(t *testing.T) {
		provider.signInAs("sub-bia", "bia@"+ssoDomain, true)
		bff.ssoSignIn(t, f, provider, "bia@"+ssoDomain, newPKCE()).expect(t, http.StatusUnauthorized, "KAGI-0014")
		provider.signInAs("sub-unverified", carlEmail, false)
		bff.ssoSignIn(t, f, provider, carlEmail, newPKCE()).expect(t, http.StatusUnauthorized, "KAGI-0014")
	})
	t.Run("the linked subject signs in after its email changed at the provider", func(t *testing.T) {
		p := newPKCE()
		provider.signInAs("sub-ana", "ana.renamed@"+ssoDomain, true)
		step := bff.ssoSignIn(t, f, provider, anaEmail, p).expect(t, http.StatusOK, "")
		bff.finishSignIn(t, f, bff.verifyTOTP(t, f, step, anaSecret), p)
		var links struct {
			Items []struct {
				Provider    string `json:"provider"`
				EmailAtLink string `json:"email_at_link"`
				LastEmail   string `json:"last_email"`
			} `json:"items"`
		}
		callAPI(t, f.api, adminToken, http.MethodGet, "/v1/users/"+ana.UserID+"/federated-identities", "", http.StatusOK, &links)
		if len(links.Items) != 1 || links.Items[0].EmailAtLink != anaEmail || links.Items[0].LastEmail != "ana.renamed@"+ssoDomain {
			t.Fatalf("links = %+v", links.Items)
		}
	})

	var rootSecret string
	t.Run("with the second factor off the provider is enough", func(t *testing.T) {
		p := newPKCE()
		step := bff.startSignIn(t, f, ssoIP, rootEmail, userPassword, p).expect(t, http.StatusOK, "")
		var done signInAnswer
		done, rootSecret = bff.enrolTOTP(t, f, step)
		session := bff.finishSignIn(t, f, done, p)
		withMFA := bff.refreshFrom(t, f, session, ssoIP)
		callKagiAs(t, f, personAPI{token: withMFA.AccessToken, key: session.key}, http.MethodPut, "/v1/mfa-policy", `{"mfa":"optional"}`, http.StatusOK, nil)

		p = newPKCE()
		provider.signInAs("sub-ana", anaEmail, true)
		done = bff.ssoSignIn(t, f, provider, anaEmail, p).expect(t, http.StatusOK, "")
		if done.body["next"] != "done" {
			t.Fatalf("step = %s", done.raw)
		}
		claims := readKumiClaims(t, bff.finishSignIn(t, f, done, p).grant.AccessToken)
		if !slices.Equal(claims.AMR, []string{"fed"}) || claims.KumiMFA != "optional" {
			t.Fatalf("amr = %v, kumi_mfa = %q", claims.AMR, claims.KumiMFA)
		}
	})
	t.Run("a step-up asks the second factor with it off and through the provider", func(t *testing.T) {
		p := newPKCE()
		provider.signInAs("sub-ana", anaEmail, true)
		step := bff.ssoSignInWith(t, f, provider, map[string]any{
			"email": anaEmail, "code_challenge": p.challenge, "nonce": "e2e-nonce", "dpop_jkt": p.key.jkt, "step_up": true,
		}).expect(t, http.StatusOK, "")
		claims := readKumiClaims(t, bff.finishSignIn(t, f, bff.verifyTOTP(t, f, step, anaSecret), p).grant.AccessToken)
		if !slices.Equal(claims.AMR, []string{"fed", "otp", "mfa"}) || claims.AuthTime == 0 {
			t.Fatalf("claims = %+v", claims)
		}
	})

	t.Run("sso required leaves the password to the emergency access", func(t *testing.T) {
		var locked problemCode
		callAPI(t, f.api, adminToken, http.MethodPut, "/v1/sign-in-policy", `{"sso":"required"}`, http.StatusConflict, &locked)
		if locked.Code != "KAGI-0045" {
			t.Fatalf("without an emergency access = %+v", locked)
		}
		callAPI(t, f.api, adminToken, http.MethodPut, "/v1/users/"+root.UserID+"/break-glass", `{"break_glass":true}`, http.StatusOK, nil)
		var policy struct {
			SSO              string   `json:"sso"`
			BreakGlass       []string `json:"break_glass"`
			PasswordsToClear int      `json:"passwords_to_clear"`
		}
		callAPI(t, f.api, adminToken, http.MethodPut, "/v1/sign-in-policy", `{"sso":"required"}`, http.StatusOK, &policy)
		if policy.SSO != "required" || !slices.Equal(policy.BreakGlass, []string{root.UserID}) || policy.PasswordsToClear != 2 {
			t.Fatalf("policy = %+v", policy)
		}

		options := bff.signIn(t, f, "discover", ssoIP, map[string]any{"email": carlEmail}).expect(t, http.StatusOK, "")
		if options.body["password"] != false || options.body["sso"] == nil {
			t.Fatalf("discover = %s", options.raw)
		}
		bff.startSignIn(t, f, ssoIP, carlEmail, userPassword, newPKCE()).expect(t, http.StatusUnauthorized, "KAGI-0014")
		callAPI(t, f.api, adminToken, http.MethodPut, "/v1/password-recovery", `{"enabled":true}`, http.StatusOK, nil)
		bff.signIn(t, f, "password-reset", ssoIP, map[string]any{"email": carlEmail}).expect(t, http.StatusAccepted, "")
		time.Sleep(2 * time.Second)
		if n := countMail(t, f.mailpit, carlEmail); n != 0 {
			t.Fatalf("%d reset links sent to a person without the emergency access", n)
		}

		p := newPKCE()
		step := bff.startSignIn(t, f, ssoIP, rootEmail, userPassword, p).expect(t, http.StatusOK, "")
		claims := readKumiClaims(t, bff.finishSignIn(t, f, bff.verifyTOTP(t, f, step, rootSecret), p).grant.AccessToken)
		if !slices.Equal(claims.AMR, []string{"pwd", "otp", "mfa"}) || claims.KumiMFA == "optional" {
			t.Fatalf("emergency amr = %v, kumi_mfa = %q", claims.AMR, claims.KumiMFA)
		}
		callAPI(t, f.api, adminToken, http.MethodPut, "/v1/users/"+root.UserID+"/break-glass", `{"break_glass":false}`, http.StatusConflict, nil)

		var audit struct {
			Data []struct {
				Action string `json:"action"`
			} `json:"data"`
		}
		callAPI(t, f.api, adminToken, http.MethodGet, "/v1/audit?limit=100", "", http.StatusOK, &audit)
		seen := map[string]int{}
		for _, entry := range audit.Data {
			seen[entry.Action]++
		}
		for _, action := range []string{"user.sso_linked", "user.sso_email_changed", "user.password_cleared", "sso_policy.updated", "signin.break_glass", "signin.password_reset_skipped"} {
			if seen[action] == 0 {
				t.Fatalf("%s not audited: %v", action, seen)
			}
		}
	})
}
