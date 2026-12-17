package bootstrap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/clock"
)

func buildKey(t *testing.T, kid string) jose.JSONWebKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: &key.PublicKey, KeyID: kid, Algorithm: string(jose.ES256), Use: "sig"}
}

func TestProcessKeySetReloadsOnAnUnknownKidAndKeepsTheCacheWhenTheProviderFails(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	current := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{buildKey(t, "k1")}}
	var failure error
	loads := 0
	set := newProcessKeySet(func() (jose.JSONWebKeySet, error) {
		loads++
		return current, failure
	}, c)

	if _, err := set.FindKey(context.Background(), "k1", jose.ES256); err != nil {
		t.Fatal(err)
	}
	current = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{buildKey(t, "k1"), buildKey(t, "k2")}}
	if _, err := set.FindKey(context.Background(), "k2", jose.ES256); !errors.Is(err, auth.ErrUnknownKey) {
		t.Fatalf("a reload within the minimum wait: %v", err)
	}
	c.Advance(2 * time.Second)
	if _, err := set.FindKey(context.Background(), "k2", jose.ES256); err != nil {
		t.Fatalf("the rotated key was not loaded: %v", err)
	}

	failure = errors.New("database down")
	c.Advance(keySetMaxAge + time.Second)
	if _, err := set.FindKey(context.Background(), "k1", jose.ES256); err != nil {
		t.Fatalf("the cached keys were dropped: %v", err)
	}
	if _, err := set.FindKey(context.Background(), "k1", jose.RS256); !errors.Is(err, auth.ErrUnknownKey) {
		t.Fatalf("another algorithm: %v", err)
	}
	if loads != 4 {
		t.Fatalf("loads = %d", loads)
	}
}

func TestConfigRefusesToStartWithoutTheRequiredSettings(t *testing.T) {
	err := Config{Leeway: time.Hour, BootstrapAdmin: BootstrapAdmin{Email: "root@example.com"}}.Validate()
	for _, want := range []string{"DATABASE_URL", "KAFKA_BROKERS", "KAGI_PLATFORM_ADMIN_SECRET", "AUTH_ISSUER", "AUTH_LEEWAY", "KAGI_BOOTSTRAP_ADMIN_PASSWORD"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("missing %s in %v", want, err)
		}
	}
}
