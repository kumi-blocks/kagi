//go:build integration

package e2e

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-auth/go/rotation"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
	"github.com/pquerna/otp/totp"
)

const (
	tokenPath     = "/api/login/oauth/access_token"
	moneyScope    = "kura:transactions:write"
	kuraResource  = "urn:kumi:kura"
	consoleURI    = "https://console.kumi.test/callback"
	userPassword  = "Correct Horse Battery 2026"
	transfersPath = "/kura/v1/transactions"
)

// dpopKey is a client's DPoP key (RFC 9449).
type dpopKey struct {
	private *ecdsa.PrivateKey
	jkt     string
}

func newDPoPKey(t *testing.T) dpopKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	thumbprint, err := (&jose.JSONWebKey{Key: &private.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return dpopKey{private: private, jkt: base64.RawURLEncoding.EncodeToString(thumbprint)}
}

// checkTokenSecurity proves ADR 16 against the running fork: the resource binds the audience, money needs a DPoP
// bound token and, for a user, the second factor, and a key rotation keeps the live tokens verifying and reaches a
// product through kagi.key.rotated.v1.
func checkTokenSecurity(t *testing.T, f startedFork, watched watchedProduct, tenant ids.UUID, adminToken, usersToken string) {
	t.Helper()
	product := startProduct(t, f)
	appID, appSecret := checkMoneyApp(t, f, product, adminToken)
	session := checkUserLoginWithMFA(t, f, product, tenant, usersToken)
	checkRotationKeepsLiveTokens(t, f, watched, appID, appSecret, session)
}

func (k dpopKey) prove(t *testing.T, method, uri, accessToken string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.private}, (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"jti": ids.NewV7().String(), "htm": method, "htu": uri, "iat": time.Now().Unix()}
	if accessToken != "" {
		hash := sha256.Sum256([]byte(accessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(hash[:])
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	IdToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	Description  string `json:"error_description"`
}

func postToken(t *testing.T, idp string, form url.Values, proof string) tokenResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, idp+tokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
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

type tokenClaims struct {
	Audience jwt.Audience `json:"aud"`
	Scope    string       `json:"scope"`
	AMR      []string     `json:"amr"`
	Cnf      *struct {
		JKT string `json:"jkt"`
	} `json:"cnf"`
}

func readClaims(t *testing.T, raw string) (tokenClaims, string) {
	t.Helper()
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var claims tokenClaims
	if err = token.UnsafeClaimsWithoutVerification(&claims); err != nil {
		t.Fatal(err)
	}
	return claims, token.Headers[0].KeyID
}

// startProduct serves a money route and a read route of Kura with kumi-auth, reading the fork's access token JWKS.
func startProduct(t *testing.T, f startedFork) *httptest.Server {
	t.Helper()
	verifier, err := auth.NewVerifier(auth.NewRemoteKeySet(f.idp+"/.well-known/access-token-jwks"), f.idp, "kura", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := auth.NewRoutePolicy(map[string]auth.Permission{"POST " + transfersPath: moneyScope, "GET /kura/v1/ledgers": "kura:ledgers:read"})
	if err != nil {
		t.Fatal(err)
	}
	authenticate := auth.NewMiddleware(verifier, policy, tenancy.IDResolver{}, slog.New(slog.DiscardHandler))
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux := http.NewServeMux()
	mux.Handle("POST "+transfersPath, authenticate(ok))
	mux.Handle("GET /kura/v1/ledgers", authenticate(ok))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func callProduct(t *testing.T, server *httptest.Server, method, path, authorization string, proofs ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", authorization)
	for _, p := range proofs {
		req.Header.Add("DPoP", p)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("WWW-Authenticate")
}

// checkMoneyApp proves the M2M side of ADR 16: a money scope is refused without DPoP, the resource binds the
// audience, and the product takes the bound token only with its proof.
func checkMoneyApp(t *testing.T, f startedFork, product *httptest.Server, adminToken string) (string, string) {
	t.Helper()
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	body := `{"name":"payments","scopes":["` + moneyScope + `","kura:ledgers:read","nagare:deliveries:read"]}`
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/apps", body, http.StatusCreated, &app)
	grant := func(scope, resource string) url.Values {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {app.ClientID}, "client_secret": {app.ClientSecret}, "scope": {scope}}
		if resource != "" {
			form.Set("resource", resource)
		}
		return form
	}

	tokensBefore := countTokens(t, f, "application in (select name from application where client_id = '"+app.ClientID+"')")
	if out := postToken(t, f.idp, grant(moneyScope, kuraResource), ""); out.Error != "invalid_request" || out.AccessToken != "" {
		t.Fatalf("a money scope without DPoP = %+v", out)
	}
	if out := postToken(t, f.idp, grant("kura:ledgers:read", "urn:kumi:ledger"), ""); out.Error != "invalid_target" {
		t.Fatalf("an unknown resource = %+v", out)
	}
	if out := postToken(t, f.idp, grant("kura:ledgers:read", "urn:kumi:kanri"), ""); out.Error != "invalid_target" {
		t.Fatalf("a resource without a scope of the client = %+v", out)
	}
	if after := countTokens(t, f, "application in (select name from application where client_id = '"+app.ClientID+"')"); after != tokensBefore {
		t.Fatalf("a refused client_credentials grant wrote a token: %s rows, %s before", after, tokensBefore)
	}
	wide := postToken(t, f.idp, grant("kura:ledgers:read nagare:deliveries:read", ""), "")
	if claims, _ := readClaims(t, wide.AccessToken); !slices.Equal(claims.Audience, jwt.Audience{"kura", "nagare"}) {
		t.Fatalf("without a resource the audience follows the scopes: %v", claims.Audience)
	}
	narrow := postToken(t, f.idp, grant("kura:ledgers:read nagare:deliveries:read", kuraResource), "")
	if claims, _ := readClaims(t, narrow.AccessToken); !slices.Equal(claims.Audience, jwt.Audience{"kura"}) || claims.Scope != "kura:ledgers:read" {
		t.Fatalf("the resource binds the audience: %+v", claims)
	}
	if status, _ := callProduct(t, product, http.MethodGet, "/kura/v1/ledgers", "Bearer "+narrow.AccessToken); status != http.StatusNoContent {
		t.Fatalf("a bearer read = %d", status)
	}

	key := newDPoPKey(t)
	bound := postToken(t, f.idp, grant(moneyScope, kuraResource), key.prove(t, http.MethodPost, f.idp+tokenPath, ""))
	claims, _ := readClaims(t, bound.AccessToken)
	if bound.TokenType != "DPoP" || claims.Cnf == nil || claims.Cnf.JKT != key.jkt || claims.AMR != nil || claims.Scope != moneyScope {
		t.Fatalf("bound token = %+v, claims = %+v", bound, claims)
	}
	checkMoneyRoute(t, product, bound.AccessToken, key)

	if status, challenge := callProduct(t, product, http.MethodPost, transfersPath, "Bearer "+narrow.AccessToken); status != http.StatusForbidden || !strings.Contains(challenge, `error="insufficient_scope"`) {
		t.Fatalf("a token without the money scope = %d %s", status, challenge)
	}
	return app.ClientID, app.ClientSecret
}

func checkMoneyRoute(t *testing.T, product *httptest.Server, token string, key dpopKey) {
	t.Helper()
	uri := product.URL + transfersPath
	proof := key.prove(t, http.MethodPost, uri, token)
	if status, challenge := callProduct(t, product, http.MethodPost, transfersPath, "DPoP "+token, proof); status != http.StatusNoContent {
		t.Fatalf("the bound token with its proof = %d %s", status, challenge)
	}
	thief := newDPoPKey(t)
	refusals := map[string][]string{
		"no proof":          {"DPoP " + token},
		"same proof again":  {"DPoP " + token, proof},
		"as a bearer token": {"Bearer " + token},
		"another key":       {"DPoP " + token, thief.prove(t, http.MethodPost, uri, token)},
		"another URL":       {"DPoP " + token, key.prove(t, http.MethodPost, product.URL+"/nagare/v1/transactions", token)},
	}
	for name, call := range refusals {
		if status, challenge := callProduct(t, product, http.MethodPost, transfersPath, call[0], call[1:]...); status != http.StatusUnauthorized || !strings.HasPrefix(challenge, "DPoP ") {
			t.Fatalf("%s = %d %s", name, status, challenge)
		}
	}
}

type console struct {
	client   *http.Client
	idp      string
	tenant   ids.UUID
	username string
}

func (c console) login(t *testing.T, challenge string, extra map[string]any) map[string]any {
	t.Helper()
	return c.loginFor(t, kuraResource, challenge, extra)
}

func (c console) loginFor(t *testing.T, resource string, challenge string, extra map[string]any) map[string]any {
	t.Helper()
	query := url.Values{
		"clientId": {c.tenant.String() + ".console"}, "responseType": {"code"}, "redirectUri": {consoleURI},
		"scope": {"openid"}, "state": {"e2e"}, "nonce": {"n"}, "code_challenge_method": {"S256"}, "code_challenge": {challenge},
		"resource": {resource},
	}
	body := map[string]any{"application": c.tenant.String() + "-console", "organization": c.tenant.String(), "type": "code"}
	if extra == nil {
		body["username"], body["password"], body["signinMethod"] = c.username, userPassword, "Password"
	}
	for k, v := range extra {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	resp, err := c.client.Post(c.idp+"/api/login?"+query.Encode(), "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err = json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (c console) postForm(t *testing.T, path string, form url.Values) map[string]any {
	t.Helper()
	resp, err := c.client.PostForm(c.idp+path, form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err = json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["status"] != "ok" {
		t.Fatalf("%s = %v", path, out)
	}
	return out
}

type userSession struct {
	key          dpopKey
	accessToken  string
	idToken      string
	refreshToken string
	clientID     string
}

// checkUserLoginWithMFA signs a console user in through the routes the login pages call: no code without the second
// factor, then the TOTP enrolment, the second factor and the code exchange with PKCE, DPoP and the resource.
func checkUserLoginWithMFA(t *testing.T, f startedFork, product *httptest.Server, tenant ids.UUID, adminToken string) userSession {
	t.Helper()
	body := fmt.Sprintf(`{"username":"alice","display_name":"Alice","email":"alice@example.com","password":%q,"scopes":["%s","kura:ledgers:read"]}`, userPassword, moneyScope)
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users", body, http.StatusCreated, nil)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := console{client: &http.Client{Jar: jar}, idp: f.idp, tenant: tenant, username: "alice"}
	verifier := strings.Repeat("v", 50)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	first := c.login(t, challenge, nil)
	if first["data"] != "RequiredMfa" {
		t.Fatalf("the password alone must not give a code: %v", first)
	}
	user := url.Values{"owner": {tenant.String()}, "name": {"alice"}, "mfaType": {"app"}}
	setup := c.postForm(t, "/api/mfa/setup/initiate", user)
	props, _ := setup["data"].(map[string]any)
	secret, _ := props["secret"].(string)
	recovery, _ := props["recoveryCodes"].([]any)
	if secret == "" || len(recovery) == 0 {
		t.Fatalf("mfa setup = %v", setup)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verify := url.Values{"owner": {tenant.String()}, "name": {"alice"}, "mfaType": {"app"}, "secret": {secret}, "passcode": {code}}
	c.postForm(t, "/api/mfa/setup/verify", verify)
	enable := url.Values{"owner": {tenant.String()}, "name": {"alice"}, "mfaType": {"app"}, "secret": {secret}, "recoveryCodes": {recovery[0].(string)}}
	c.postForm(t, "/api/mfa/setup/enable", enable)

	second := c.login(t, challenge, nil)
	if second["data"] != "NextMfa" {
		t.Fatalf("an enrolled user is asked for the second factor: %v", second)
	}
	wrong := c.login(t, challenge, map[string]any{"passcode": "000000", "mfaType": "app"})
	if wrong["status"] == "ok" {
		t.Fatalf("a wrong passcode gave a code: %v", wrong)
	}
	if again := c.login(t, challenge, nil); again["data"] != "NextMfa" {
		t.Fatalf("the second factor is asked again: %v", again)
	}
	next, err := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	ofAlice := fmt.Sprintf("organization = '%s' and \"user\" = 'alice'", tenant)
	refused := c.loginFor(t, "urn:kumi:nagare", challenge, map[string]any{"passcode": next, "mfaType": "app"})
	if refused["status"] == "ok" || !strings.Contains(fmt.Sprint(refused["msg"]), "no scope") {
		t.Fatalf("a resource alice holds no scope of gave a code: %v", refused)
	}
	if rows := countTokens(t, f, ofAlice); rows != "0" {
		t.Fatalf("a refused authorize wrote %s token rows", rows)
	}
	if again := c.login(t, challenge, nil); again["data"] != "NextMfa" {
		t.Fatalf("the second factor is asked after a refused authorize: %v", again)
	}
	signed := c.login(t, challenge, map[string]any{"passcode": next, "mfaType": "app"})
	authCode, _ := signed["data"].(string)
	if signed["status"] != "ok" || authCode == "" {
		t.Fatalf("the second factor gives the code: %v", signed)
	}

	key := newDPoPKey(t)
	clientID := tenant.String() + ".console"
	exchange := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {authCode}, "code_verifier": {verifier}, "resource": {kuraResource}}
	if unbound := postToken(t, f.idp, exchange, ""); unbound.Error != "invalid_request" || unbound.AccessToken != "" {
		t.Fatalf("a code with a money scope redeemed without DPoP = %+v", unbound)
	}
	if rows := countTokens(t, f, ofAlice); rows != "1" {
		t.Fatalf("the refused redemption must keep the code's one row, found %s", rows)
	}
	out := postToken(t, f.idp, exchange, key.prove(t, http.MethodPost, f.idp+tokenPath, ""))
	claims, _ := readClaims(t, out.AccessToken)
	if out.AccessToken == "" || !slices.Equal(claims.Audience, jwt.Audience{"kura"}) || !slices.Contains(claims.AMR, "mfa") || claims.Cnf == nil || claims.Cnf.JKT != key.jkt || !strings.Contains(claims.Scope, moneyScope) {
		t.Fatalf("user token = %+v, claims = %+v", out, claims)
	}
	checkMoneyRoute(t, product, out.AccessToken, key)
	return userSession{key: key, accessToken: out.AccessToken, idToken: out.IdToken, refreshToken: out.RefreshToken, clientID: clientID}
}

func (s userSession) refresh(t *testing.T, f startedFork) tokenResponse {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {s.clientID}, "refresh_token": {s.refreshToken}, "resource": {kuraResource}}
	out := postToken(t, f.idp, form, s.key.prove(t, http.MethodPost, f.idp+tokenPath, ""))
	if out.AccessToken == "" {
		t.Fatalf("refresh = %+v", out)
	}
	claims, _ := readClaims(t, out.AccessToken)
	if !slices.Contains(claims.AMR, "mfa") || claims.Cnf == nil || claims.Cnf.JKT != s.key.jkt || !slices.Equal(claims.Audience, jwt.Audience{"kura"}) {
		t.Fatalf("refreshed claims = %+v", claims)
	}
	return out
}

// checkRotationKeepsLiveTokens adds the next key version of both rings the way an operator does with the local
// provider. Tokens issued before the switch keep verifying after it, and a third version waits for the retired key.
func checkRotationKeepsLiveTokens(t *testing.T, f startedFork, watched watchedProduct, appID, appSecret string, session userSession) {
	t.Helper()
	before := issueToken(t, f.idp, appID, appSecret, "kura:ledgers:read")
	_, beforeKID := readClaims(t, before)
	_, beforeIdKID := readClaims(t, session.idToken)
	watched.accept(t, before)

	writeKeyVersion(t, f.keysDir, signingRing, 2)
	writeKeyVersion(t, f.keysDir, signingRing+"-id-token", 2)
	var after string
	deadline := time.Now().Add(time.Minute)
	for {
		after = issueToken(t, f.idp, appID, appSecret, "kura:ledgers:read")
		if _, kid := readClaims(t, after); kid != beforeKID {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the new access token key never started signing")
		}
		time.Sleep(time.Second)
	}
	_, afterKID := readClaims(t, after)
	verifyAccessTokens(t, f, before, after)
	checkPublished(t, f, rotation.DefaultTopic, rotation.EventType, f.platform)
	watched.accept(t, after)

	writeKeyVersion(t, f.keysDir, signingRing, 3)
	time.Sleep(3 * 2 * time.Second)
	verifyAccessTokens(t, f, before)
	if _, kid := readClaims(t, issueToken(t, f.idp, appID, appSecret, "kura:ledgers:read")); kid != afterKID {
		t.Fatalf("the third version signs before the first retired: %s", kid)
	}

	refreshed := session.refresh(t, f)
	_, refreshedIdKID := readClaims(t, refreshed.IdToken)
	if refreshedIdKID == beforeIdKID {
		t.Fatal("the new id token key never started signing")
	}
	verifyIdTokens(t, f, session.idToken, refreshed.IdToken)
}

func verifyAccessTokens(t *testing.T, f startedFork, tokens ...string) {
	t.Helper()
	verifier, err := auth.NewVerifier(auth.NewRemoteKeySet(f.idp+"/.well-known/access-token-jwks"), f.idp, "kura", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		if _, err := verifier.Verify(context.Background(), token); err != nil {
			t.Fatalf("a live token stopped verifying after the rotation: %v", err)
		}
	}
}

func verifyIdTokens(t *testing.T, f startedFork, tokens ...string) {
	t.Helper()
	var jwks jose.JSONWebKeySet
	readJSON(t, f.idp+"/.well-known/jwks", &jwks)
	for _, raw := range tokens {
		token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatal(err)
		}
		keys := jwks.Key(token.Headers[0].KeyID)
		if len(keys) == 0 {
			t.Fatalf("the id token key %s left the jwks_uri", token.Headers[0].KeyID)
		}
		var claims map[string]any
		if err = token.Claims(keys[0].Key, &claims); err != nil {
			t.Fatalf("id token: %v", err)
		}
	}
}

func writeKeyVersion(t *testing.T, keysDir, ring string, version int) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(keysDir, ring, fmt.Sprintf("v%d.pem", version))
	writeFile(t, path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	now := time.Now()
	if err = os.Chtimes(path, now, now); err != nil {
		t.Fatal(err)
	}
}

// countTokens answers how many rows of the engine's token table match where.
func countTokens(t *testing.T, f startedFork, where string) string {
	t.Helper()
	return queryEngineSQL(t, f, "select count(*)::text from token where "+where)
}
