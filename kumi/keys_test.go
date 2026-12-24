package kumi

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-keys/go/keys"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys/keystest"
)

const testRing = "kumi-token-signing"

func useFakePort(t *testing.T) *keystest.Fake {
	t.Helper()
	k, fake := keystest.NewKeys(t, "kagi-totp")
	for _, ring := range []string{testRing, testRing + idTokenRingSuffix} {
		if err := k.Signer().EnsureRing(context.Background(), ring, keys.ES256); err != nil {
			t.Fatal(err)
		}
	}
	Use(k, testRing, testRing+idTokenRingSuffix)
	t.Cleanup(func() {
		mu.Lock()
		current = nil
		mu.Unlock()
	})
	return fake
}

func readCurrentKid(t *testing.T) string {
	t.Helper()
	p, err := readPort()
	if err != nil {
		t.Fatal(err)
	}
	versions, err := p.keys.Signer().ListVersions(context.Background(), testRing)
	if err != nil || len(versions) == 0 {
		t.Fatalf("versions = %v, %v", versions, err)
	}
	return versions[len(versions)-1].KID
}

func TestEncryptAndDecryptRoundTripWithinTheSameContext(t *testing.T) {
	useFakePort(t)

	sealed, err := Encrypt(PurposeTotp, testTenant, "JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	if !IsCiphertext(sealed) || strings.Contains(sealed, "JBSWY3DPEHPK3PXP") {
		t.Fatalf("sealed = %q", sealed)
	}

	opened, err := Decrypt(PurposeTotp, testTenant, sealed)
	if err != nil || opened != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("opened = %q, %v", opened, err)
	}

	if _, err = Decrypt(PurposeTotp, "another-tenant", sealed); err == nil {
		t.Fatal("a ciphertext opened under another tenant")
	}
	if _, err = Decrypt(PurposeToken, testTenant, sealed); err == nil {
		t.Fatal("a ciphertext opened under another purpose")
	}
}

func TestEncryptLeavesEmptyAndSealedValuesAsTheyAre(t *testing.T) {
	useFakePort(t)

	if sealed, err := Encrypt(PurposeTotp, testTenant, ""); err != nil || sealed != "" {
		t.Fatalf("sealed = %q, %v", sealed, err)
	}
	sealed, _ := Encrypt(PurposeTotp, testTenant, "secret")
	if again, err := Encrypt(PurposeTotp, testTenant, sealed); err != nil || again != sealed {
		t.Fatalf("sealed twice: %q, %v", again, err)
	}
	if opened, err := Decrypt(PurposeTotp, testTenant, "legacy-plaintext"); err != nil || opened != "legacy-plaintext" {
		t.Fatalf("opened = %q, %v", opened, err)
	}
}

func TestCallsFailWhenThePortIsDown(t *testing.T) {
	fake := useFakePort(t)
	kid := readCurrentKid(t)
	fake.SetUnavailable(true)

	if _, err := Encrypt(PurposeTotp, testTenant, "secret"); !errors.Is(err, keys.ErrUnavailable) {
		t.Fatalf("Encrypt err = %v", err)
	}
	if _, err := Sign(kid, []byte("input")); !errors.Is(err, keys.ErrUnavailable) {
		t.Fatalf("Sign err = %v", err)
	}
}

func TestCallsFailBeforeInit(t *testing.T) {
	if _, err := Encrypt(PurposeTotp, testTenant, "secret"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Encrypt err = %v", err)
	}
	if _, err := Decrypt(PurposeTotp, testTenant, "kk1.x"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Decrypt err = %v", err)
	}
	if _, err := Sign("kid", nil); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Sign err = %v", err)
	}
	if _, err := FindPublicKey("kid"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("FindPublicKey err = %v", err)
	}
}

func TestBuildPublicKeyPemPublishesTheVersionOfTheKid(t *testing.T) {
	useFakePort(t)
	kid := readCurrentKid(t)

	certificate, err := BuildPublicKeyPem(kid)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(certificate))
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatalf("certificate = %q", certificate)
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := keys.BuildKeyID(public); got != kid {
		t.Fatalf("kid = %q, want %q", got, kid)
	}

	if _, err = BuildPublicKeyPem("unknown"); err == nil {
		t.Fatal("an unknown kid was published")
	}
}

func TestInitRefusesAMissingOrNonES256Configuration(t *testing.T) {
	t.Setenv("KEYS_PROVIDER", "")
	if err := Init(context.Background()); err == nil {
		t.Fatal("Init accepted no provider")
	}

	t.Setenv("KEYS_PROVIDER", "local")
	t.Setenv("KEYS_CIPHER_KEY", "kagi-totp")
	t.Setenv("KEYS_SIGNING_RING", "")
	if err := Init(context.Background()); err == nil {
		t.Fatal("Init accepted no signing ring")
	}

	t.Setenv("KEYS_SIGNING_RING", testRing)
	t.Setenv("KEYS_SIGNING_ALGORITHM", "EdDSA")
	if err := Init(context.Background()); err == nil {
		t.Fatal("Init accepted EdDSA")
	}
}

func TestReadIDTokenKeysSignsWithItsOwnRing(t *testing.T) {
	useFakePort(t)
	got, err := ReadIDTokenKeys()
	if err != nil {
		t.Fatal(err)
	}
	if got.Signing.KID == readCurrentKid(t) || len(got.Published) != 1 || got.Published[0].KID != got.Signing.KID {
		t.Fatalf("keys = %+v", got)
	}
	ring, err := ReadIDTokenRing()
	if err != nil || ring == "" {
		t.Fatalf("ring = %q, %v", ring, err)
	}
}

func TestSelectIDTokenKeysPrepublishesByCreationTime(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	delay := 15 * time.Minute
	version := func(kid string, age time.Duration) keys.SigningKeyVersion {
		return keys.SigningKeyVersion{KID: kid, Algorithm: keys.ES256, CreatedAt: now.Add(-age)}
	}
	kids := func(vs []keys.SigningKeyVersion) []string {
		res := make([]string, 0, len(vs))
		for _, v := range vs {
			res = append(res, v.KID)
		}
		return res
	}
	cases := []struct {
		name      string
		versions  []keys.SigningKeyVersion
		signing   string
		published []string
	}{
		{"first start", []keys.SigningKeyVersion{version("v1", 0)}, "v1", []string{"v1"}},
		{"new version waits", []keys.SigningKeyVersion{version("v2", time.Minute), version("v1", time.Hour)}, "v1", []string{"v1", "v2"}},
		{"new version signs after the delay", []keys.SigningKeyVersion{version("v1", time.Hour), version("v2", delay)}, "v2", []string{"v1", "v2"}},
		{"the one before stays, older ones leave", []keys.SigningKeyVersion{version("v1", 3*time.Hour), version("v2", 2*time.Hour), version("v3", time.Hour), version("v4", time.Minute)}, "v3", []string{"v2", "v3", "v4"}},
		{"another algorithm is skipped", []keys.SigningKeyVersion{{KID: "ed", Algorithm: keys.Algorithm("EdDSA"), CreatedAt: now.Add(-time.Hour)}, version("v1", time.Minute)}, "v1", []string{"v1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := selectIDTokenKeys(tc.versions, now, delay)
			if !ok || got.Signing.KID != tc.signing || !slices.Equal(kids(got.Published), tc.published) {
				t.Fatalf("keys = %s %v", got.Signing.KID, kids(got.Published))
			}
		})
	}
	if _, ok := selectIDTokenKeys(nil, now, delay); ok {
		t.Fatal("an empty ring has no key")
	}
}

func TestReadIDTokenRingDefaultsToASeparateRing(t *testing.T) {
	t.Setenv(idTokenRingEnv, "")
	if got := readIDTokenRing("kumi-token-signing"); got != "kumi-token-signing-id-token" {
		t.Fatalf("ring = %q", got)
	}
	t.Setenv(idTokenRingEnv, "custom")
	if got := readIDTokenRing("kumi-token-signing"); got != "custom" {
		t.Fatalf("ring = %q", got)
	}
}
