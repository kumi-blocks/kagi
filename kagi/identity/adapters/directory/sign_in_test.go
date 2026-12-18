package directory

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/proxy"
)

const consoleIssuer = "https://idp.kumi.test"

type consoleKey struct {
	private *ecdsa.PrivateKey
	kid     string
}

func newConsoleKey(t *testing.T, kid string) consoleKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return consoleKey{private: private, kid: kid}
}

// startConsoleJWKS serves the console's keys; the fork fetches them with the client proxy.InitHttpClient sets at start.
func startConsoleJWKS(t *testing.T, keys ...consoleKey) string {
	t.Helper()
	if proxy.DefaultHttpClient == nil {
		proxy.DefaultHttpClient = http.DefaultClient
	}
	var set jose.JSONWebKeySet
	for _, k := range keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: &k.private.PublicKey, KeyID: k.kid, Algorithm: string(jose.ES256), Use: "sig"})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func (k consoleKey) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: k.private, KeyID: k.kid}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func buildAssertionClaims(change func(map[string]any)) map[string]any {
	now := time.Now()
	claims := map[string]any{
		"iss": domain.ConsoleClientID, "sub": domain.ConsoleClientID, "aud": consoleIssuer, "jti": ids.NewV7().String(),
		"iat": now.Unix(), "exp": now.Add(30 * time.Second).Unix(), ClaimClientIP: "198.51.100.7", ClaimUserAgent: "Firefox",
	}
	if change != nil {
		change(claims)
	}
	return claims
}

func TestConsoleAssertionGivesTheBrowserOfItsClaims(t *testing.T) {
	key := newConsoleKey(t, "console-1")
	clients := NewConsoleClients(startConsoleJWKS(t, key), consoleIssuer, time.Minute)

	client, err := clients.VerifyConsoleAssertion(t.Context(), key.sign(t, buildAssertionClaims(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if client.IP != "198.51.100.7" || client.UserAgent != "Firefox" {
		t.Fatalf("client = %+v", client)
	}
}

func TestConsoleAssertionIsTakenOnce(t *testing.T) {
	key := newConsoleKey(t, "console-1")
	clients := NewConsoleClients(startConsoleJWKS(t, key), consoleIssuer, time.Minute)
	assertion := key.sign(t, buildAssertionClaims(nil))

	if _, err := clients.VerifyConsoleAssertion(t.Context(), assertion); err != nil {
		t.Fatal(err)
	}
	_, err := clients.VerifyConsoleAssertion(t.Context(), assertion)
	if !errs.HasCode(err, errs.Unauthenticated) {
		t.Fatalf("replayed assertion: %v", err)
	}
}

func TestConsoleAssertionIsRefused(t *testing.T) {
	key := newConsoleKey(t, "console-1")
	stranger := newConsoleKey(t, "console-1")
	clients := NewConsoleClients(startConsoleJWKS(t, key), consoleIssuer, time.Minute)
	now := time.Now()

	cases := map[string]string{
		"empty":       "",
		"not a jwt":   "not-a-jwt",
		"another key": stranger.sign(t, buildAssertionClaims(nil)),
		"expired": key.sign(t, buildAssertionClaims(func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(-2*time.Minute).Unix(), now.Add(-time.Minute).Unix()
		})),
		"too long":          key.sign(t, buildAssertionClaims(func(c map[string]any) { c["exp"] = now.Add(10 * time.Minute).Unix() })),
		"another audience":  key.sign(t, buildAssertionClaims(func(c map[string]any) { c["aud"] = "https://other.kumi.test" })),
		"another issuer":    key.sign(t, buildAssertionClaims(func(c map[string]any) { c["iss"] = "someone" })),
		"no jti":            key.sign(t, buildAssertionClaims(func(c map[string]any) { delete(c, "jti") })),
		"no client ip":      key.sign(t, buildAssertionClaims(func(c map[string]any) { delete(c, ClaimClientIP) })),
		"invalid client ip": key.sign(t, buildAssertionClaims(func(c map[string]any) { c[ClaimClientIP] = "not-an-ip" })),
	}
	for name, assertion := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := clients.VerifyConsoleAssertion(t.Context(), assertion); !errs.HasCode(err, errs.Unauthenticated) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}
