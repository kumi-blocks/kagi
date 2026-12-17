// Copyright 2026 The Kumi Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package object

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys/keystest"
)

const (
	kumiTestRing   = "kumi-token-signing"
	kumiTestTenant = "0b5e2f1a-6c1d-4a7e-9f00-2f6b8c3d4e5f"
)

func useKumiFakePort(t *testing.T) (*keys.Keys, *keystest.Fake) {
	t.Helper()
	k, fake := keystest.NewKeys(t, "kagi-totp")
	if err := k.Signer().EnsureRing(context.Background(), kumiTestRing, keys.ES256); err != nil {
		t.Fatal(err)
	}
	kumi.Use(k, kumiTestRing)
	return k, fake
}

func listKumiKids(t *testing.T, k *keys.Keys) []string {
	t.Helper()
	versions, err := k.Signer().ListVersions(context.Background(), kumiTestRing)
	if err != nil {
		t.Fatal(err)
	}
	kids := []string{}
	for _, v := range versions {
		kids = append(kids, v.KID)
	}
	return kids
}

func buildKumiCert(t *testing.T, keyReference string, previousKeyId string) *Cert {
	t.Helper()
	cert := &Cert{Owner: "admin", Name: "cert-kumi", Type: "x509", KeyStorage: CertKeyStorageKumi, KeyReference: keyReference, PreviousKeyId: previousKeyId, PrivateKey: "must be dropped"}
	if err := cert.populateContent(); err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestKumiCertPublishesTheCurrentAndThePreviousKey(t *testing.T) {
	k, _ := useKumiFakePort(t)
	first := listKumiKids(t, k)[0]
	if _, err := k.Signer().Rotate(context.Background(), kumiTestRing); err != nil {
		t.Fatal(err)
	}
	second := listKumiKids(t, k)[1]

	cert := buildKumiCert(t, first, second)

	if cert.PrivateKey != "" || cert.KeyId != first || cert.CryptoAlgorithm != "ES256" {
		t.Fatalf("cert = %+v", cert)
	}
	current := getJsonWebKey(cert)
	previous := getPreviousJsonWebKey(cert)
	if current == nil || current.KeyID != first || previous == nil || previous.KeyID != second {
		t.Fatalf("current = %v, previous = %v", current, previous)
	}

	missing := &Cert{Owner: "admin", Name: "cert-kumi", Type: "x509", KeyStorage: CertKeyStorageKumi, KeyReference: "unknown"}
	if err := missing.populateContent(); err == nil {
		t.Fatal("a cert with an unknown kid was saved")
	}
}

func TestKumiSigningKeyRefusesOtherCertsAndAlgorithms(t *testing.T) {
	k, _ := useKumiFakePort(t)
	cert := buildKumiCert(t, listKumiKids(t, k)[0], "")

	if _, err := getJwtSigningKey(jwt.SigningMethodRS256, cert); err == nil {
		t.Fatal("RS256 was accepted")
	}
	databaseCert := &Cert{Owner: "admin", Name: "cert-built-in", Type: "x509", PrivateKey: "key"}
	if _, err := getJwtSigningKey(jwt.SigningMethodES256, databaseCert); err == nil {
		t.Fatal("a cert with the private key in the database signed a token")
	}
}

func TestKumiSignedAccessTokenVerifiesWithThePublishedKey(t *testing.T) {
	k, _ := useKumiFakePort(t)
	cert := buildKumiCert(t, listKumiKids(t, k)[0], "")
	key, err := getJwtSigningKey(jwt.SigningMethodES256, cert)
	if err != nil {
		t.Fatal(err)
	}

	claims := jwt.MapClaims{
		"tokenType":      "access-token",
		"tid":            kumiTestTenant,
		"azp":            kumiTestTenant + ".payments",
		"scope":          "",
		"exp":            jwt.NewNumericDate(time.Now().Add(time.Hour)),
		kumi.ScopesClaim: "ledger:write ledger:read",
	}
	tokenString, err := signJwtToken(jwt.NewWithClaims(jwt.SigningMethodES256, claims), key)
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := ParseJwtToken(tokenString, cert)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scope != "ledger:read ledger:write" {
		t.Fatalf("scope = %q", parsed.Scope)
	}

	verified := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(tokenString, verified, func(token *jwt.Token) (any, error) {
		return getJsonWebKey(cert).Key, nil
	}, jwt.WithValidMethods([]string{"ES256"}))
	if err != nil || !token.Valid {
		t.Fatal(err)
	}
	if token.Header["kid"] != cert.KeyId || verified["client_id"] != kumiTestTenant+".payments" || verified[kumi.ScopesClaim] != nil {
		t.Fatalf("header = %v, claims = %v", token.Header, verified)
	}
	aud, _ := verified.GetAudience()
	if strings.Join(aud, ",") != "kura" {
		t.Fatalf("aud = %v", aud)
	}
}

func TestKumiSignedResignKeepsTheRuleAndTheCurrentKid(t *testing.T) {
	k, _ := useKumiFakePort(t)
	cert := buildKumiCert(t, listKumiKids(t, k)[0], "")
	key, _ := getJwtSigningKey(jwt.SigningMethodES256, cert)
	tokenString, err := signJwtToken(jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"tokenType": "access-token", "tid": kumiTestTenant, "azp": "app", "scope": "ledger:read", kumi.ScopesClaim: "ledger:read ledger:write",
	}), key)
	if err != nil {
		t.Fatal(err)
	}

	resigned, err := resignJwtToken(tokenString, jwt.SigningMethodES256, key, func(claims jwt.MapClaims) {
		claims["cnf"] = &DPoPConfirmation{JKT: "thumbprint"}
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := ParseJwtToken(resigned, cert)
	if err != nil || claims.Scope != "ledger:read" || claims.Cnf == nil {
		t.Fatalf("claims = %+v, %v", claims, err)
	}
}

func TestKumiSignRefusesAnAccessTokenWithoutTenant(t *testing.T) {
	k, _ := useKumiFakePort(t)
	cert := buildKumiCert(t, listKumiKids(t, k)[0], "")
	key, _ := getJwtSigningKey(jwt.SigningMethodES256, cert)

	_, err := signJwtToken(jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"tokenType": "access-token", kumi.ScopesClaim: "ledger:read"}), key)
	if err == nil {
		t.Fatal("an access token without tid was signed")
	}
}

func TestKumiUserSecretsAreSealedForTheDatabaseOnly(t *testing.T) {
	useKumiFakePort(t)
	user := &User{
		Owner:                kumiTestTenant,
		Name:                 "alice",
		TotpSecret:           "JBSWY3DPEHPK3PXP",
		RecoveryCodes:        []string{"code-1", "code-2"},
		OriginalToken:        "idp-access",
		OriginalRefreshToken: "idp-refresh",
		Properties:           map[string]string{"oauth_GitHub_accessToken": "gh-access", "oauth_GitHub_username": "alice", "kumi_scopes": "ledger:read"},
	}

	user.BeforeInsert()
	sealedTotp := user.TotpSecret
	for _, value := range []string{user.TotpSecret, user.RecoveryCodes[0], user.RecoveryCodes[1], user.OriginalToken, user.OriginalRefreshToken, user.Properties["oauth_GitHub_accessToken"]} {
		if !kumi.IsCiphertext(value) {
			t.Fatalf("%q was written in plaintext", value)
		}
	}
	if user.Properties["oauth_GitHub_username"] != "alice" || user.Properties["kumi_scopes"] != "ledger:read" {
		t.Fatalf("properties = %v", user.Properties)
	}

	loaded := *user
	loaded.RecoveryCodes = append([]string{}, user.RecoveryCodes...)
	loaded.Properties = map[string]string{}
	for name, value := range user.Properties {
		loaded.Properties[name] = value
	}
	loaded.AfterLoad()
	if loaded.TotpSecret != "JBSWY3DPEHPK3PXP" || loaded.RecoveryCodes[1] != "code-2" || loaded.OriginalRefreshToken != "idp-refresh" || loaded.Properties["oauth_GitHub_accessToken"] != "gh-access" {
		t.Fatalf("loaded = %+v", loaded)
	}

	loaded.BeforeUpdate()
	if loaded.TotpSecret != sealedTotp {
		t.Fatal("an unchanged secret was encrypted again on update")
	}
	loaded.AfterUpdate()
	loaded.TotpSecret = "NEWSECRET"
	loaded.BeforeUpdate()
	if loaded.TotpSecret == sealedTotp || !kumi.IsCiphertext(loaded.TotpSecret) {
		t.Fatalf("a changed secret kept the old ciphertext: %q", loaded.TotpSecret)
	}
}

func TestKumiWriteFailsClosedWhenThePortIsDown(t *testing.T) {
	_, fake := useKumiFakePort(t)
	fake.SetUnavailable(true)
	application := &Application{Owner: "admin", Name: "payments", Organization: kumiTestTenant, ClientSecret: "plain"}

	defer func() {
		if recover() == nil {
			t.Fatal("the write went on without encryption")
		}
		if application.ClientSecret != "plain" {
			t.Fatalf("client secret = %q", application.ClientSecret)
		}
	}()
	application.BeforeInsert()
}

func TestKumiApplicationProviderAndTokenSecretsRoundTrip(t *testing.T) {
	useKumiFakePort(t)
	application := &Application{Owner: "admin", Name: "payments", Organization: kumiTestTenant, ClientSecret: "app-secret"}
	provider := &Provider{Owner: kumiTestTenant, Name: "okta", ClientSecret: "idp-secret", ClientSecret2: "idp-secret-2"}
	token := &Token{Owner: "admin", Name: "t1", Organization: kumiTestTenant, AccessToken: "a.b.c", RefreshToken: "d.e.f", IdToken: "g.h.i"}

	application.BeforeInsert()
	provider.BeforeUpdate()
	token.BeforeInsert()
	for _, value := range []string{application.ClientSecret, provider.ClientSecret, provider.ClientSecret2, token.AccessToken, token.RefreshToken, token.IdToken} {
		if !kumi.IsCiphertext(value) {
			t.Fatalf("%q was written in plaintext", value)
		}
	}
	if len(application.ClientSecret) > 1000 {
		t.Fatalf("the sealed client secret does not fit its column: %d", len(application.ClientSecret))
	}

	application.AfterLoad()
	provider.AfterLoad()
	token.AfterLoad()
	if application.ClientSecret != "app-secret" || provider.ClientSecret2 != "idp-secret-2" || token.IdToken != "g.h.i" {
		t.Fatalf("application = %q, provider = %q, token = %q", application.ClientSecret, provider.ClientSecret2, token.IdToken)
	}

	partial := &Token{ExpiresIn: 0}
	partial.BeforeUpdate()
	if partial.AccessToken != "" {
		t.Fatal("an empty token was encrypted")
	}
}

func TestKumiJwksPublishesOnlyTheCertsOfThePort(t *testing.T) {
	k, _ := useKumiFakePort(t)
	kumiCert := buildKumiCert(t, listKumiKids(t, k)[0], "")
	databaseCert := &Cert{Owner: "admin", Name: "cert-built-in", Type: "x509", PrivateKey: "key"}

	certs := filterKumiCerts([]*Cert{databaseCert, kumiCert})

	if len(certs) != 1 || certs[0] != kumiCert {
		t.Fatalf("certs = %v", certs)
	}
}

func TestKumiTokenResponseAnswersTheGrantedScope(t *testing.T) {
	k, _ := useKumiFakePort(t)
	cert := buildKumiCert(t, listKumiKids(t, k)[0], "")
	key, _ := getJwtSigningKey(jwt.SigningMethodES256, cert)
	accessToken, err := signJwtToken(jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"tokenType": "access-token", "tid": kumiTestTenant, "azp": "app", "scope": "openid ledger:read ledger:write", kumi.ScopesClaim: "ledger:read",
	}), key)
	if err != nil {
		t.Fatal(err)
	}

	if got := readKumiGrantedScope(accessToken, "openid ledger:read ledger:write"); got != "ledger:read" {
		t.Fatalf("scope = %q", got)
	}
	if got := readKumiGrantedScope("not-a-jwt", "openid"); got != "openid" {
		t.Fatalf("scope = %q", got)
	}
}
