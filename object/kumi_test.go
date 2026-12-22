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
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys/keystest"
)

const (
	kumiTestRing        = "kumi-token-signing"
	kumiTestIdTokenRing = "kumi-token-signing-id-token"
	kumiTestTenant      = "0b5e2f1a-6c1d-4a7e-9f00-2f6b8c3d4e5f"
)

func TestMain(m *testing.M) {
	kumi.UseScopeRule(func(string, auth.Caller, string) bool { return true })
	os.Exit(m.Run())
}

func useKumiFakePort(t *testing.T) (*keys.Keys, *keystest.Fake) {
	t.Helper()
	k, fake := keystest.NewKeys(t, "kagi-totp")
	for _, ring := range []string{kumiTestRing, kumiTestIdTokenRing} {
		if err := k.Signer().EnsureRing(context.Background(), ring, keys.ES256); err != nil {
			t.Fatal(err)
		}
	}
	kumi.Use(k, kumiTestRing, kumiTestIdTokenRing)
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
		"iat":            jwt.NewNumericDate(time.Now()),
		"tid":            kumiTestTenant,
		kumi.CallerClaim: "app",
		"azp":            kumiTestTenant + ".payments",
		"scope":          "",
		"exp":            jwt.NewNumericDate(time.Now().Add(time.Hour)),
		kumi.ScopesClaim: "kura:write kura:read",
	}
	tokenString, err := signJwtToken(jwt.NewWithClaims(jwt.SigningMethodES256, claims), key)
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := ParseJwtToken(tokenString, cert)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scope != "kura:read kura:write" {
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
		"tokenType": "access-token", "iat": time.Now().Unix(), "tid": kumiTestTenant, "kumi_caller": "app", "azp": "app", "scope": "kura:read", kumi.ScopesClaim: "kura:read kura:write",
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
	if err != nil || claims.Scope != "kura:read" || claims.Cnf == nil {
		t.Fatalf("claims = %+v, %v", claims, err)
	}
}

func TestKumiSignRefusesAnAccessTokenWithoutTenant(t *testing.T) {
	k, _ := useKumiFakePort(t)
	cert := buildKumiCert(t, listKumiKids(t, k)[0], "")
	key, _ := getJwtSigningKey(jwt.SigningMethodES256, cert)

	_, err := signJwtToken(jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"tokenType": "access-token", kumi.ScopesClaim: "kura:read"}), key)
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
		Properties:           map[string]string{"oauth_GitHub_accessToken": "gh-access", "oauth_GitHub_username": "alice", "kumi_scopes": "kura:read"},
	}

	user.BeforeInsert()
	sealedTotp := user.TotpSecret
	for _, value := range []string{user.TotpSecret, user.RecoveryCodes[0], user.RecoveryCodes[1], user.OriginalToken, user.OriginalRefreshToken, user.Properties["oauth_GitHub_accessToken"]} {
		if !kumi.IsCiphertext(value) {
			t.Fatalf("%q was written in plaintext", value)
		}
	}
	if user.Properties["oauth_GitHub_username"] != "alice" || user.Properties["kumi_scopes"] != "kura:read" {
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
	application := &Application{Owner: "admin", Name: "payments", Organization: kumiTestTenant, ClientSecret: "app-secret", PreviousClientSecret: "app-secret-0"}
	provider := &Provider{Owner: kumiTestTenant, Name: "okta", ClientSecret: "idp-secret", ClientSecret2: "idp-secret-2"}
	token := &Token{Owner: "admin", Name: "t1", Organization: kumiTestTenant, AccessToken: "a.b.c", RefreshToken: "d.e.f", IdToken: "g.h.i"}

	application.BeforeInsert()
	provider.BeforeUpdate()
	token.BeforeInsert()
	for _, value := range []string{application.ClientSecret, application.PreviousClientSecret, provider.ClientSecret, provider.ClientSecret2, token.AccessToken, token.RefreshToken, token.IdToken} {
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
	if application.ClientSecret != "app-secret" || application.PreviousClientSecret != "app-secret-0" || provider.ClientSecret2 != "idp-secret-2" || token.IdToken != "g.h.i" {
		t.Fatalf("application = %q, provider = %q, token = %q", application.ClientSecret, provider.ClientSecret2, token.IdToken)
	}

	partial := &Token{ExpiresIn: 0}
	partial.BeforeUpdate()
	if partial.AccessToken != "" {
		t.Fatal("an empty token was encrypted")
	}
}

func TestThePreviousClientSecretWorksOnlyUntilItsTime(t *testing.T) {
	now := time.Now().Unix()
	for name, c := range map[string]struct {
		previous string
		expires  int64
		secret   string
		want     bool
	}{
		"current":                      {"old", now + 60, "new", true},
		"previous in the overlap":      {"old", now + 60, "old", true},
		"previous after the overlap":   {"old", now - 1, "old", false},
		"never rotated":                {"", 0, "old", false},
		"no secret":                    {"", now + 60, "", false},
		"another":                      {"old", now + 60, "other", false},
		"current after the overlap":    {"old", now - 1, "new", true},
		"previous without a set limit": {"old", 0, "old", false},
	} {
		application := &Application{ClientSecret: "new", PreviousClientSecret: c.previous, PreviousSecretExpireTime: c.expires}
		if got := application.IsClientSecret(c.secret); got != c.want {
			t.Errorf("%s = %v", name, got)
		}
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
		"tokenType": "access-token", "iat": time.Now().Unix(), "tid": kumiTestTenant, "kumi_caller": "app", "azp": "app", "scope": "openid kura:read kura:write", kumi.ScopesClaim: "kura:read",
	}), key)
	if err != nil {
		t.Fatal(err)
	}

	if got := readKumiGrantedScope(accessToken, "openid kura:read kura:write"); got != "kura:read" {
		t.Fatalf("scope = %q", got)
	}
	if got := readKumiGrantedScope("not-a-jwt", "openid"); got != "openid" {
		t.Fatalf("scope = %q", got)
	}
}

func TestKumiAccessTokenIsTypedAndTheIdTokenSignsWithItsOwnKey(t *testing.T) {
	k, _ := useKumiFakePort(t)
	cert := buildKumiCert(t, listKumiKids(t, k)[0], "")
	key, _ := getJwtSigningKey(jwt.SigningMethodES256, cert)

	accessToken, err := signJwtToken(jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"tokenType": "access-token", "iat": time.Now().Unix(), "tid": kumiTestTenant, "kumi_caller": "app", "azp": "app", kumi.ScopesClaim: "kura:read",
	}), key)
	if err != nil {
		t.Fatal(err)
	}
	idToken, err := signJwtToken(jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"tokenType": "id-token", "sub": "user"}), key)
	if err != nil {
		t.Fatal(err)
	}

	access, _, _ := jwt.NewParser().ParseUnverified(accessToken, jwt.MapClaims{})
	if access.Header["typ"] != "at+jwt" || access.Header["kid"] != cert.KeyId {
		t.Fatalf("access token header = %v", access.Header)
	}

	idKeys, err := listKumiIdTokenJsonWebKeys()
	if err != nil || len(idKeys) != 1 {
		t.Fatalf("id token keys = %v, %v", idKeys, err)
	}
	parsed, err := jwt.Parse(idToken, func(token *jwt.Token) (any, error) {
		return idKeys[0].Key, nil
	}, jwt.WithValidMethods([]string{"ES256"}))
	if err != nil || !parsed.Valid {
		t.Fatal(err)
	}
	if parsed.Header["typ"] != "JWT" || parsed.Header["kid"] != idKeys[0].KeyID || parsed.Header["kid"] == cert.KeyId {
		t.Fatalf("id token header = %v", parsed.Header)
	}
	if _, err = ParseJwtToken(idToken, cert); err == nil {
		t.Fatal("the id token verified with the access token key")
	}
}

func TestKumiRefusesTheGrantsKumiDoesNotUse(t *testing.T) {
	everything := []string{"password", "token", "id_token", "client_credentials", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange", "urn:ietf:params:oauth:grant-type:jwt-bearer", "urn:ietf:params:oauth:grant-type:device_code"}
	for _, grantType := range everything {
		allowed := grantType == "client_credentials" || grantType == "refresh_token"
		if IsGrantTypeValid(grantType, everything) != allowed {
			t.Errorf("grant %s valid = %v", grantType, !allowed)
		}
	}
	if !IsGrantTypeValid("authorization_code", nil) {
		t.Error("authorization_code was refused")
	}
}

func TestKumiRefusesTokensForADisabledApplication(t *testing.T) {
	tokenError := checkKumiTokenIssuance(&Application{Owner: "admin", Name: "console", Organization: kumiTestTenant, DisableSignin: true})
	if tokenError == nil || tokenError.Error != InvalidClient {
		t.Fatalf("token error = %+v", tokenError)
	}
}

func TestTokenCarriesTheTenantAndTheScopesOfTheColumns(t *testing.T) {
	application := &Application{Owner: "admin", Name: "payments", Organization: kumiTestTenant, Scopes: []*ScopeItem{{Name: "kura:ledgers:read"}, {Name: "kura:ledgers:write"}}}
	person := &User{Owner: kumiTestTenant, Name: "ana", Type: "normal-user", EffectiveScopes: []string{"kagi:users:read", "kanri:tenant:read"}}
	if got := readGrantedScopes(application, person); got != "kagi:users:read kanri:tenant:read" {
		t.Fatalf("a person's scopes = %q", got)
	}
	if got := readGrantedScopes(application, &User{Type: "application", EffectiveScopes: []string{"kagi:users:read"}}); got != "kura:ledgers:read kura:ledgers:write" {
		t.Fatalf("an application's scopes = %q", got)
	}

	other := "1c6f3a2b-7d2e-4b8f-a011-3a7c9d4e5f60"
	person.Properties = map[string]string{kumi.ScopesClaim: "kura:transactions:write"}
	attributes := []*JwtItem{
		{Name: kumi.TenantClaim, Category: "Static Value", Value: other, Type: "String"},
		{Name: kumi.ScopesClaim, Category: "Static Value", Value: "kura:transactions:write", Type: "String"},
		{Name: kumi.CallerClaim, Category: "Static Value", Value: "operator", Type: "String"},
	}
	person.Properties[kumi.CallerClaim] = "operator"
	caller, err := readKumiCaller(application, person)
	if err != nil {
		t.Fatal(err)
	}
	claims := getClaimsCustom(Claims{User: person, Tid: application.Organization, GrantedScopes: readGrantedScopes(application, person), Caller: caller},
		[]string{"Properties." + kumi.ScopesClaim, "Properties." + kumi.CallerClaim}, attributes)
	if claims[kumi.CallerClaim] != "person" {
		t.Fatalf("a property or an attribute replaced the caller: %v", claims[kumi.CallerClaim])
	}
	if claims[kumi.TenantClaim] != kumiTestTenant || claims[kumi.ScopesClaim] != "kagi:users:read kanri:tenant:read" {
		t.Fatalf("a property or an attribute replaced the columns: tid = %v, scopes = %v", claims[kumi.TenantClaim], claims[kumi.ScopesClaim])
	}
}

func TestKumiApplicationLoadsWithTheCappedLifetime(t *testing.T) {
	useKumiFakePort(t)
	application := &Application{Owner: "admin", Name: "payments", Organization: kumiTestTenant, ExpireInHours: 168}
	application.AfterLoad()
	if application.ExpireInHours != kumi.MaxAccessTokenHours {
		t.Fatalf("expire in hours = %v", application.ExpireInHours)
	}
}

func TestKumiAccessTokenJwksLeavesTheIdTokenKeyOut(t *testing.T) {
	k, _ := useKumiFakePort(t)
	kids := listKumiKids(t, k)
	if _, err := k.Signer().Rotate(context.Background(), kumiTestRing); err != nil {
		t.Fatal(err)
	}
	cert := buildKumiCert(t, listKumiKids(t, k)[1], kids[0])
	idKeys, err := listKumiIdTokenJsonWebKeys()
	if err != nil {
		t.Fatal(err)
	}

	jwks := buildKumiAccessTokenJsonWebKeySet([]*Cert{cert, {Owner: "admin", Name: "cert-built-in", Type: "x509", PrivateKey: "key"}})

	got := []string{}
	for _, key := range jwks.Keys {
		got = append(got, key.KeyID)
	}
	if strings.Join(got, ",") != cert.KeyId+","+kids[0] {
		t.Fatalf("kids = %v", got)
	}
	if len(jwks.Key(idKeys[0].KeyID)) != 0 {
		t.Fatal("the id token key is in the products JWKS")
	}
}

func TestKumiAccessTokenPassesTheProductVerifierAndTheOtherTokensDoNot(t *testing.T) {
	k, _ := useKumiFakePort(t)
	cert := buildKumiCert(t, listKumiKids(t, k)[0], "")
	key, _ := getJwtSigningKey(jwt.SigningMethodES256, cert)
	const issuer = "https://auth.kumi.test"
	now := time.Now()
	sign := func(claims jwt.MapClaims) string {
		t.Helper()
		raw, err := signJwtToken(jwt.NewWithClaims(jwt.SigningMethodES256, claims), key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	verifier, err := auth.NewVerifier(auth.NewStaticKeySet(buildKumiAccessTokenJsonWebKeySet([]*Cert{cert}).Keys...), issuer, "kura", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	accessToken := sign(jwt.MapClaims{
		"tokenType": "access-token", "iss": issuer, "sub": "payments", "azp": kumiTestTenant + ".payments", "tid": kumiTestTenant, "kumi_caller": "app",
		"scope": "", kumi.ScopesClaim: "kura:read kura:write", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	claims, err := verifier.Verify(context.Background(), accessToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims.TenantID.String() != kumiTestTenant || claims.ClientID != kumiTestTenant+".payments" || strings.Join(claims.Scopes, " ") != "kura:read kura:write" {
		t.Fatalf("claims = %+v", claims)
	}
	if lifetime := claims.ExpiresAt.Sub(claims.IssuedAt); lifetime > 5*time.Minute {
		t.Fatalf("lifetime = %v", lifetime)
	}

	for name, tokenType := range map[string]string{"id token": "id-token", "refresh token": "refresh-token"} {
		other := sign(jwt.MapClaims{
			"tokenType": tokenType, "iss": issuer, "sub": "payments", "aud": "kura", "tid": kumiTestTenant, "client_id": "x",
			"scope": "kura:read", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		})
		if _, err = verifier.Verify(context.Background(), other); err == nil {
			t.Fatalf("the %s passed as an access token", name)
		}
	}
}

func TestKumiIpAllowlistKeepsEachKeyApart(t *testing.T) {
	org := &Organization{IpAllowlist: []*IpAllowlistEntry{
		{Cidr: "203.0.113.0/24", Label: "office", Key: IpAllowlistConsole},
		{Cidr: "2001:db8::/32", Label: "office v6", Key: IpAllowlistConsole},
	}}
	cases := []struct {
		key, ip string
		want    bool
	}{
		{IpAllowlistConsole, "203.0.113.9", true},
		{IpAllowlistConsole, "2001:db8::1", true},
		{IpAllowlistConsole, "198.51.100.1", false},
		{IpAllowlistConsole, "not an ip", false},
		{IpAllowlistApi, "198.51.100.1", true},
	}
	for _, c := range cases {
		if got := IsKumiIpAllowed(org, c.key, c.ip); got != c.want {
			t.Errorf("%s %s = %v", c.key, c.ip, got)
		}
	}
	if !IsKumiIpAllowed(&Organization{}, IpAllowlistConsole, "198.51.100.1") || !IsKumiIpAllowed(nil, IpAllowlistApi, "") {
		t.Fatal("an empty list lets every IP in")
	}
}
