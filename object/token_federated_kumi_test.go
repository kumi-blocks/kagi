package object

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
	"github.com/kumi-blocks/kagi/proxy"
)

func TestAnIssuerThatDoesNotAnswerDelaysOnlyItsOwnTokens(t *testing.T) {
	proxy.InitHttpClient()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	release, asked := make(chan struct{}), make(chan struct{}, 1)
	stuck := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		asked <- struct{}{}
		<-release
	}))
	t.Cleanup(stuck.Close)
	t.Cleanup(func() { close(release) })
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	}))
	t.Cleanup(healthy.Close)

	go func() {
		_, _ = getFederatedKey(&FederatedCredential{Issuer: "platform.kanri", JwksUri: stuck.URL}, "k1", false)
	}()
	<-asked
	found := make(chan error, 1)
	go func() {
		_, err := getFederatedKey(&FederatedCredential{Issuer: "console", JwksUri: healthy.URL}, "k1", false)
		found <- err
	}()
	select {
	case err := <-found:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(federatedFetchTimeout / 2):
		t.Fatal("the keys of the console waited for the ones of another issuer")
	}
}
