//go:build integration

package kumi

import (
	"context"
	"os"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestPortAgainstVaultTransit(t *testing.T) {
	if os.Getenv("KEYS_PROVIDER") != "vault" {
		t.Skip("set KEYS_PROVIDER=vault and the KEYS_VAULT_* variables to run against a Vault")
	}
	if err := Init(context.Background()); err != nil {
		t.Fatal(err)
	}

	sealed, err := Encrypt(PurposeTotp, testTenant, "JBSWY3DPEHPK3PXP")
	if err != nil || !IsCiphertext(sealed) {
		t.Fatalf("sealed = %q, %v", sealed, err)
	}
	if opened, err := Decrypt(PurposeTotp, testTenant, sealed); err != nil || opened != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("opened = %q, %v", opened, err)
	}
	if _, err := Decrypt(PurposeTotp, "another-tenant", sealed); err == nil {
		t.Fatal("a ciphertext opened under another tenant")
	}

	p, _ := readPort()
	versions, err := p.keys.Signer().ListVersions(context.Background(), p.ring)
	if err != nil || len(versions) == 0 {
		t.Fatalf("versions = %v, %v", versions, err)
	}
	kid := versions[len(versions)-1].KID
	public, err := FindPublicKey(kid)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0"
	signature, err := Sign(kid, []byte(signingInput))
	if err != nil {
		t.Fatal(err)
	}
	if err = jwt.SigningMethodES256.Verify(signingInput, signature, public); err != nil {
		t.Fatalf("the Vault signature does not verify: %v", err)
	}
}
