package idp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

const (
	testClientId  = "kagi-console"
	testVerifier  = "verifier-of-the-kagi-flow-0123456789-abcdefghij"
	testDirectory = "8c6a1f2e-9d3b-4c5a-a1e2-3f4b5c6d7e8f"
)

type signingKey struct {
	kid     string
	private *ecdsa.PrivateKey
}

func newSigningKey(t *testing.T, kid string) signingKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signingKey{kid: kid, private: private}
}

// testIdP is an OpenID provider on httptest: discovery under any path prefix, its JWKS, a token endpoint that wants
// the PKCE verifier and answers the id token the test sets, and a userinfo endpoint
type testIdP struct {
	server    *httptest.Server
	mu        sync.Mutex
	published []signingKey
	idToken   string
	userInfo  map[string]interface{}
	verifiers []string
}

func startTestIdP(t *testing.T, keys ...signingKey) *testIdP {
	t.Helper()
	idp := &testIdP{published: keys}
	idp.server = httptest.NewServer(http.HandlerFunc(idp.serve))
	t.Cleanup(idp.server.Close)
	return idp
}

func (p *testIdP) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration"):
		issuer := p.server.URL + strings.TrimSuffix(r.URL.Path, "/.well-known/openid-configuration")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": issuer, "authorization_endpoint": p.server.URL + "/authorize", "token_endpoint": p.server.URL + "/token",
			"userinfo_endpoint": p.server.URL + "/userinfo", "jwks_uri": p.server.URL + "/jwks",
		})
	case r.URL.Path == "/jwks":
		set := jose.JSONWebKeySet{}
		for _, k := range p.published {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: &k.private.PublicKey, KeyID: k.kid, Algorithm: "ES256", Use: "sig"})
		}
		_ = json.NewEncoder(w).Encode(set)
	case r.URL.Path == "/token":
		_ = r.ParseForm()
		p.verifiers = append(p.verifiers, r.PostForm.Get("code_verifier"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": p.idToken})
	case r.URL.Path == "/userinfo":
		_ = json.NewEncoder(w).Encode(p.userInfo)
	default:
		http.NotFound(w, r)
	}
}

func (p *testIdP) publish(keys ...signingKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.published = keys
}

func (p *testIdP) answer(idToken string, userInfo map[string]interface{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.idToken, p.userInfo = idToken, userInfo
}

func signIdToken(t *testing.T, key signingKey, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = key.kid
	raw, err := token.SignedString(key.private)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func buildIdTokenClaims(issuer string, nonce string) jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss": issuer, "sub": "person-1", "aud": testClientId, "nonce": nonce, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"email": "ana@acme.test", "email_verified": true, "name": "Ana",
	}
}

func newTestProvider(t *testing.T, info ProviderInfo) *OidcIdProvider {
	t.Helper()
	info.ClientId, info.ClientSecret, info.CodeVerifier, info.State = testClientId, "secret", testVerifier, "state-1"
	provider, err := NewOidcIdProvider(&info, "https://console.kumi.test/bff/sso/callback")
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func signInAt(provider *OidcIdProvider) (*UserInfo, error) {
	token, err := provider.GetToken("code-1")
	if err != nil {
		return nil, err
	}
	return provider.GetUserInfo(token)
}

var nonceSequence int

func nextNonce() string {
	nonceSequence++
	return fmt.Sprintf("nonce-%d-%d", time.Now().UnixNano(), nonceSequence)
}

func TestKumiOidcSignInVerifiesTheIdTokenOfTheIssuer(t *testing.T) {
	key := newSigningKey(t, "k1")
	idp := startTestIdP(t, key)
	nonce := nextNonce()
	provider := newTestProvider(t, ProviderInfo{Type: "Custom", Issuer: idp.server.URL, Nonce: nonce})
	idp.answer(signIdToken(t, key, buildIdTokenClaims(idp.server.URL, nonce)), map[string]interface{}{
		"sub": "person-1", "email": "mallory@evil.test", "email_verified": true, "picture": "https://acme.test/ana.png",
	})

	userInfo, err := signInAt(provider)
	if err != nil {
		t.Fatal(err)
	}
	if userInfo.Id != "person-1" || userInfo.Email != "ana@acme.test" || !userInfo.EmailVerified {
		t.Fatalf("the userinfo answer overrode the id token: %+v", userInfo)
	}
	if userInfo.AvatarUrl != "https://acme.test/ana.png" {
		t.Fatalf("the userinfo answer adds what the id token lacks: %+v", userInfo)
	}
	if len(idp.verifiers) != 1 || idp.verifiers[0] != testVerifier {
		t.Fatalf("the code went without the PKCE verifier: %v", idp.verifiers)
	}
}

func TestKumiOidcSignInRefusesABadIdToken(t *testing.T) {
	key := newSigningKey(t, "k1")
	other := newSigningKey(t, "k1")
	idp := startTestIdP(t, key)
	issuer := idp.server.URL

	cases := []struct {
		name   string
		key    signingKey
		change func(claims jwt.MapClaims, nonce string)
		want   string
	}{
		{"bad signature", other, nil, "signature"},
		{"unknown kid", newSigningKey(t, "k9"), nil, "signature"},
		{"wrong aud", key, func(c jwt.MapClaims, _ string) { c["aud"] = "another-client" }, "aud"},
		{"aud of two without azp", key, func(c jwt.MapClaims, _ string) { c["aud"] = []string{testClientId, "another-client"} }, "azp"},
		{"azp of another client", key, func(c jwt.MapClaims, _ string) { c["azp"] = "another-client" }, "azp"},
		{"wrong iss", key, func(c jwt.MapClaims, _ string) { c["iss"] = "https://attacker.test" }, "iss"},
		{"no nonce", key, func(c jwt.MapClaims, _ string) { delete(c, "nonce") }, "nonce"},
		{"another request's nonce", key, func(c jwt.MapClaims, _ string) { c["nonce"] = "nonce-of-another-flow" }, "nonce"},
		{"expired", key, func(c jwt.MapClaims, _ string) { c["exp"] = time.Now().Add(-2 * time.Minute).Unix() }, "expired"},
		{"no exp", key, func(c jwt.MapClaims, _ string) { delete(c, "exp") }, "exp"},
		{"issued in the future", key, func(c jwt.MapClaims, _ string) { c["iat"] = time.Now().Add(10 * time.Minute).Unix() }, "iat"},
		{"no iat", key, func(c jwt.MapClaims, _ string) { delete(c, "iat") }, "iat"},
		{"not valid yet", key, func(c jwt.MapClaims, _ string) { c["nbf"] = time.Now().Add(10 * time.Minute).Unix() }, "not valid yet"},
		{"no sub", key, func(c jwt.MapClaims, _ string) { delete(c, "sub") }, "sub"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nonce := nextNonce()
			claims := buildIdTokenClaims(issuer, nonce)
			if tc.change != nil {
				tc.change(claims, nonce)
			}
			idp.answer(signIdToken(t, tc.key, claims), nil)
			_, err := signInAt(newTestProvider(t, ProviderInfo{Type: "Custom", Issuer: issuer, Nonce: nonce}))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it about %q", err, tc.want)
			}
		})
	}
}

func TestKumiOidcSignInRefusesTokensWithoutAnAsymmetricSignature(t *testing.T) {
	idp := startTestIdP(t, newSigningKey(t, "k1"))
	nonce := nextNonce()
	claims := buildIdTokenClaims(idp.server.URL, nonce)
	hmac, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{hmac, unsigned, "not.a.token"} {
		idp.answer(raw, nil)
		if _, err = signInAt(newTestProvider(t, ProviderInfo{Type: "Custom", Issuer: idp.server.URL, Nonce: nonce})); err == nil {
			t.Fatalf("%s was taken", raw)
		}
	}
}

func TestKumiOidcSignInTakesANonceOnce(t *testing.T) {
	key := newSigningKey(t, "k1")
	idp := startTestIdP(t, key)
	nonce := nextNonce()
	idp.answer(signIdToken(t, key, buildIdTokenClaims(idp.server.URL, nonce)), nil)
	if _, err := signInAt(newTestProvider(t, ProviderInfo{Type: "Custom", Issuer: idp.server.URL, Nonce: nonce})); err != nil {
		t.Fatal(err)
	}
	_, err := signInAt(newTestProvider(t, ProviderInfo{Type: "Custom", Issuer: idp.server.URL, Nonce: nonce}))
	if err == nil || !strings.Contains(err.Error(), "already been used") {
		t.Fatalf("a replayed id token = %v", err)
	}
}

func TestKumiOidcSignInRequiresTheNonceAndPkceOfTheRequest(t *testing.T) {
	key := newSigningKey(t, "k1")
	idp := startTestIdP(t, key)
	idp.answer(signIdToken(t, key, buildIdTokenClaims(idp.server.URL, "")), nil)
	if _, err := signInAt(newTestProvider(t, ProviderInfo{Type: "Custom", Issuer: idp.server.URL})); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("a request without a nonce = %v", err)
	}

	provider := newTestProvider(t, ProviderInfo{Type: "Custom", Issuer: idp.server.URL, Nonce: nextNonce()})
	provider.CodeVerifier = ""
	sent := len(idp.verifiers)
	if _, err := provider.GetToken("code-1"); err == nil || !strings.Contains(err.Error(), "PKCE") {
		t.Fatalf("a code without the verifier = %v", err)
	}
	if len(idp.verifiers) != sent {
		t.Fatal("the code went to the provider without PKCE")
	}
}

func TestKumiOidcSignInFollowsTheRotationOfTheIssuersKeys(t *testing.T) {
	interval := jwksRefreshInterval
	t.Cleanup(func() { jwksRefreshInterval = interval })

	first, second := newSigningKey(t, "k1"), newSigningKey(t, "k2")
	idp := startTestIdP(t, first)
	issuer := idp.server.URL
	signIn := func(key signingKey) error {
		nonce := nextNonce()
		idp.answer(signIdToken(t, key, buildIdTokenClaims(issuer, nonce)), nil)
		_, err := signInAt(newTestProvider(t, ProviderInfo{Type: "Custom", Issuer: issuer, Nonce: nonce}))
		return err
	}
	if err := signIn(first); err != nil {
		t.Fatal(err)
	}

	idp.publish(first, second)
	jwksRefreshInterval = time.Hour
	if err := signIn(second); err == nil {
		t.Fatal("an unknown kid fetched the JWKS again before the refresh interval")
	}
	jwksRefreshInterval = 0
	if err := signIn(second); err != nil {
		t.Fatalf("the rotated key = %v", err)
	}
	if err := signIn(first); err != nil {
		t.Fatalf("the key still published = %v", err)
	}
}

func TestKumiGoogleSignInNeedsTheHostedDomain(t *testing.T) {
	key := newSigningKey(t, "k1")
	idp := startTestIdP(t, key)
	issuer := googleIssuer
	t.Cleanup(func() { googleIssuer = issuer })
	googleIssuer = idp.server.URL

	cases := []struct {
		name, hd, verified string
		ok                 bool
	}{
		{"the verified domain", "acme.test", "acme.test", true},
		{"the domain in another case", "ACME.test", "acme.test", true},
		{"another domain", "evil.test", "acme.test", false},
		{"a personal account", "", "acme.test", false},
		{"no verified domain", "acme.test", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nonce := nextNonce()
			claims := buildIdTokenClaims(googleIssuer, nonce)
			if tc.hd != "" {
				claims["hd"] = tc.hd
			}
			idp.answer(signIdToken(t, key, claims), nil)
			_, err := signInAt(newTestProvider(t, ProviderInfo{Type: "Google", HostedDomain: tc.verified, Nonce: nonce}))
			if tc.ok != (err == nil) || (!tc.ok && !strings.Contains(err.Error(), "hd")) {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

func TestKumiMicrosoftSignInNeedsTheConfiguredDirectory(t *testing.T) {
	key := newSigningKey(t, "k1")
	idp := startTestIdP(t, key)
	format := microsoftIssuerFormat
	t.Cleanup(func() { microsoftIssuerFormat = format })
	microsoftIssuerFormat = idp.server.URL + "/%s/v2.0"
	issuer := idp.server.URL + "/" + testDirectory + "/v2.0"

	nonce := nextNonce()
	claims := buildIdTokenClaims(issuer, nonce)
	claims["tid"], claims["oid"] = testDirectory, "object-of-ana"
	idp.answer(signIdToken(t, key, claims), nil)
	userInfo, err := signInAt(newTestProvider(t, ProviderInfo{Type: "AzureAD", DirectoryId: testDirectory, Nonce: nonce}))
	if err != nil {
		t.Fatal(err)
	}
	if userInfo.Id != "object-of-ana" {
		t.Fatalf("the subject of a microsoft account is its oid: %+v", userInfo)
	}

	nonce = nextNonce()
	claims = buildIdTokenClaims(issuer, nonce)
	claims["tid"], claims["oid"] = "0f0f0f0f-0000-4000-8000-000000000000", "object-of-mallory"
	idp.answer(signIdToken(t, key, claims), nil)
	if _, err = signInAt(newTestProvider(t, ProviderInfo{Type: "AzureAD", DirectoryId: testDirectory, Nonce: nonce})); err == nil || !strings.Contains(err.Error(), "tid") {
		t.Fatalf("an account of another directory = %v", err)
	}

	nonce = nextNonce()
	claims = buildIdTokenClaims(issuer, nonce)
	claims["tid"] = testDirectory
	idp.answer(signIdToken(t, key, claims), nil)
	if _, err = signInAt(newTestProvider(t, ProviderInfo{Type: "AzureAD", DirectoryId: testDirectory, Nonce: nonce})); err == nil || !strings.Contains(err.Error(), "oid") {
		t.Fatalf("an id token without oid = %v", err)
	}
}

func TestKumiOidcAuthUrlCarriesStateNonceAndPkce(t *testing.T) {
	idp := startTestIdP(t, newSigningKey(t, "k1"))
	format := microsoftIssuerFormat
	t.Cleanup(func() { microsoftIssuerFormat = format })
	microsoftIssuerFormat = idp.server.URL + "/%s/v2.0"

	provider := newTestProvider(t, ProviderInfo{Type: "AzureAD", DirectoryId: testDirectory, Nonce: "n-1"})
	raw, err := provider.GetAuthUrl("ana@acme.test")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(testVerifier))
	q := u.Query()
	want := map[string]string{
		"response_type": "code", "client_id": testClientId, "state": "state-1", "nonce": "n-1", "code_challenge_method": "S256",
		"code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "login_hint": "ana@acme.test", "domain_hint": "acme.test",
		"scope": "openid email profile", "redirect_uri": "https://console.kumi.test/bff/sso/callback",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Fatalf("%s = %q, want %q (%s)", k, q.Get(k), v, raw)
		}
	}

	provider.Nonce = ""
	if _, err = provider.GetAuthUrl("ana@acme.test"); err == nil {
		t.Fatal("an authorization request without a nonce")
	}
}

func TestKumiOidcSignInNeedsAnIdToken(t *testing.T) {
	provider := newTestProvider(t, ProviderInfo{Type: "Custom", Issuer: "https://idp.kumi.test", Nonce: "n"})
	if _, err := provider.CustomIdProvider.GetUserInfo(&oauth2.Token{AccessToken: "at"}); err == nil || !strings.Contains(err.Error(), "id_token") {
		t.Fatalf("a token answer without an id token = %v", err)
	}
}
