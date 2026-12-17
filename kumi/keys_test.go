package kumi

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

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

func TestListIdTokenKeysAnswersTheNewestKeysOfItsOwnRing(t *testing.T) {
	useFakePort(t)
	p, _ := readPort()
	for range 3 {
		if _, err := p.keys.Signer().Rotate(context.Background(), p.idTokenRing); err != nil {
			t.Fatal(err)
		}
	}
	versions, err := p.keys.Signer().ListVersions(context.Background(), p.idTokenRing)
	if err != nil {
		t.Fatal(err)
	}

	got, err := ListIdTokenKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != publishedIdTokenKeys || got[0].KID != versions[len(versions)-1].KID {
		t.Fatalf("keys = %v, versions = %v", got, versions)
	}
	if got[0].KID == readCurrentKid(t) {
		t.Fatal("the id token key is the access token key")
	}
}

func TestReadIdTokenRingDefaultsToASeparateRing(t *testing.T) {
	t.Setenv(idTokenRingEnv, "")
	if got := readIdTokenRing("kumi-token-signing"); got != "kumi-token-signing-id-token" {
		t.Fatalf("ring = %q", got)
	}
	t.Setenv(idTokenRingEnv, "custom")
	if got := readIdTokenRing("kumi-token-signing"); got != "custom" {
		t.Fatalf("ring = %q", got)
	}
}
