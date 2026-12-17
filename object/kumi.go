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
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/beego/beego/v2/core/logs"
	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kumi-blocks/kagi/kumi"
)

// CertKeyStorageKumi is the KeyStorage of a cert whose key lives in the Kumi key port (ADR-0032): KeyReference is
// the kid of the signing version, PreviousKeyId the kid still published in the JWKS
const CertKeyStorageKumi = "Kumi"

type kumiSigningKey struct {
	kid string
}

func (p *Cert) IsKumiKey() bool {
	return p.KeyStorage == CertKeyStorageKumi
}

// filterKumiCerts keeps the JWKS to the keys of the port: a key whose private part is in the database never
// verifies a token
func filterKumiCerts(certs []*Cert) []*Cert {
	res := []*Cert{}
	for _, cert := range certs {
		if cert.IsKumiKey() {
			res = append(res, cert)
		}
	}
	return res
}

func getKumiSigningKey(method jwt.SigningMethod, cert *Cert) (*kumiSigningKey, error) {
	if !cert.IsKumiKey() {
		return nil, fmt.Errorf("the cert: %s does not keep its key in the Kumi key port, only such certs sign tokens", cert.GetId())
	}
	if method.Alg() != jwt.SigningMethodES256.Alg() {
		return nil, fmt.Errorf("the cert: %s signs only ES256, the application asks for %s", cert.GetId(), method.Alg())
	}
	if cert.KeyReference == "" {
		return nil, fmt.Errorf("the key reference of the cert: %s should not be empty", cert.GetId())
	}
	return &kumiSigningKey{kid: cert.KeyReference}, nil
}

func signKumiJwtToken(token *jwt.Token, key *kumiSigningKey) (string, error) {
	claims, err := convertClaimsToMap(token.Claims)
	if err != nil {
		return "", err
	}
	if err = kumi.ApplyTokenRule(claims); err != nil {
		return "", err
	}

	kid, sign := key.kid, kumi.Sign
	if kumi.IsIdToken(claims) {
		idTokenKeys, err := kumi.ReadIdTokenKeys()
		if err != nil {
			return "", err
		}
		kid, sign = idTokenKeys.Signing.KID, kumi.SignIdToken
	}

	signed := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims(claims))
	signed.Header["kid"] = kid
	signed.Header["typ"] = kumi.BuildHeaderType(claims)
	signingString, err := signed.SigningString()
	if err != nil {
		return "", err
	}
	signature, err := sign(kid, []byte(signingString))
	if err != nil {
		return "", err
	}
	return signingString + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// GetKumiAccessTokenJsonWebKeySet answers the JWKS the products verify with: only the keys of the access token
// certs, so that a token signed by the id token key never verifies in a product
func GetKumiAccessTokenJsonWebKeySet() (jose.JSONWebKeySet, error) {
	certs, err := getJsonWebKeySetCerts("")
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	return buildKumiAccessTokenJsonWebKeySet(certs), nil
}

func buildKumiAccessTokenJsonWebKeySet(certs []*Cert) jose.JSONWebKeySet {
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	for _, cert := range filterKumiCerts(certs) {
		if jwk := getJsonWebKey(cert); jwk != nil {
			jwks.Keys = append(jwks.Keys, *jwk)
		}
		if jwk := getPreviousJsonWebKey(cert); jwk != nil {
			jwks.Keys = append(jwks.Keys, *jwk)
		}
	}
	return jwks
}

// listKumiIdTokenJsonWebKeys answers the keys of the id token ring, which the relying parties verify id tokens with;
// the access token keys come from the certs
func listKumiIdTokenJsonWebKeys() ([]jose.JSONWebKey, error) {
	idTokenKeys, err := kumi.ReadIdTokenKeys()
	if err != nil {
		return nil, err
	}
	res := []jose.JSONWebKey{}
	for _, v := range idTokenKeys.Published {
		res = append(res, jose.JSONWebKey{Key: v.PublicKey, KeyID: v.KID, Algorithm: jwt.SigningMethodES256.Alg(), Use: "sig"})
	}
	return res, nil
}

// checkKumiTokenTenant refuses an access token whose tid is not the organization that owns the application: a
// wrong tid attribute, written by Kagi or by the Casdoor administration, never becomes access to another tenant
func checkKumiTokenTenant(application *Application, token *jwt.Token) error {
	claims, err := convertClaimsToMap(token.Claims)
	if err != nil {
		return err
	}
	if !kumi.IsAccessToken(claims) {
		return nil
	}
	if tid, _ := claims["tid"].(string); tid != application.Organization {
		return fmt.Errorf("kumi: the tid %q of the access token is not the organization %q of the application %s", tid, application.Organization, application.GetId())
	}
	return nil
}

// checkKumiTokenIssuance refuses new tokens for a disabled application or organization: suspending a tenant
// disables its organization in Kagi, and every grant, not only the sign-in pages, must honor it
func checkKumiTokenIssuance(application *Application) *TokenError {
	if application.DisableSignin {
		return &TokenError{Error: InvalidClient, ErrorDescription: fmt.Sprintf("the application: %s is disabled", application.GetId())}
	}
	organization, err := getOrganization("admin", application.Organization)
	if err != nil || organization == nil {
		return &TokenError{Error: InvalidClient, ErrorDescription: fmt.Sprintf("the organization: %s of the application is not available", application.Organization)}
	}
	if organization.DisableSignin {
		return &TokenError{Error: InvalidClient, ErrorDescription: fmt.Sprintf("the organization: %s is disabled", organization.Name)}
	}
	return nil
}

// readKumiGrantedScope answers the scope the Kumi rule granted, which the access token carries, instead of the
// requested one the token row keeps
func readKumiGrantedScope(accessToken string, requested string) string {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(accessToken, claims); err != nil {
		return requested
	}
	if _, processed := claims["client_id"]; !processed {
		return requested
	}
	granted, _ := claims["scope"].(string)
	return granted
}

func convertClaimsToMap(claims jwt.Claims) (map[string]interface{}, error) {
	raw, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	res := map[string]interface{}{}
	if err = decoder.Decode(&res); err != nil {
		return nil, err
	}
	return res, nil
}

func (p *Cert) populateKumiContent() error {
	if p.Type != "x509" {
		return fmt.Errorf("only the x509 certs that sign tokens can keep the key in the Kumi key port, the cert: %s is %s", p.GetId(), p.Type)
	}
	p.KeyReference = strings.TrimSpace(p.KeyReference)
	if p.KeyReference == "" {
		return fmt.Errorf("the key reference of the cert: %s should not be empty", p.GetId())
	}
	certificate, err := kumi.BuildPublicKeyPem(p.KeyReference)
	if err != nil {
		return err
	}

	p.PreviousKeyId = strings.TrimSpace(p.PreviousKeyId)
	previousCertificate := ""
	if p.PreviousKeyId != "" && p.PreviousKeyId != p.KeyReference {
		previousCertificate, err = kumi.BuildPublicKeyPem(p.PreviousKeyId)
		if err != nil {
			return err
		}
	}

	p.CryptoAlgorithm = jwt.SigningMethodES256.Alg()
	p.PrivateKey = ""
	p.KeyId = p.KeyReference
	p.Certificate = certificate
	p.PreviousCertificate = previousCertificate
	p.ExpireTime = ""
	return nil
}

func sealKumiValue(purpose string, tenantId string, value string) string {
	sealed, err := kumi.Encrypt(purpose, tenantId, value)
	if err != nil {
		panic(fmt.Errorf("kumi: failed to encrypt a %s secret of %s, the write is refused: %w", purpose, tenantId, err))
	}
	return sealed
}

func openKumiValue(purpose string, tenantId string, value string) string {
	opened, err := kumi.Decrypt(purpose, tenantId, value)
	if err != nil {
		logs.Error("kumi: failed to decrypt a %s secret of %s: %v", purpose, tenantId, err)
		return value
	}
	return opened
}

func chooseKumiTenant(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return "admin"
}

func isKumiIdpTokenProperty(name string) bool {
	return strings.HasPrefix(name, "oauth_") && (strings.HasSuffix(name, "_accessToken") || strings.HasSuffix(name, "_refreshToken"))
}

// The user is written on most sign-ins, so the values it was loaded with keep their ciphertext instead of being
// encrypted again on every update
func (user *User) sealKumiUserValue(purpose string, value string) string {
	if sealed, ok := user.kumiSealed[purpose+"|"+value]; ok {
		return sealed
	}
	return sealKumiValue(purpose, chooseKumiTenant(user.Owner), value)
}

func (user *User) openKumiUserValue(purpose string, value string) string {
	opened := openKumiValue(purpose, chooseKumiTenant(user.Owner), value)
	if opened != value {
		if user.kumiSealed == nil {
			user.kumiSealed = map[string]string{}
		}
		user.kumiSealed[purpose+"|"+opened] = value
	}
	return opened
}

func (user *User) transformKumiFields(transform func(purpose string, value string) string) {
	user.TotpSecret = transform(kumi.PurposeTotp, user.TotpSecret)
	for i := range user.RecoveryCodes {
		user.RecoveryCodes[i] = transform(kumi.PurposeTotp, user.RecoveryCodes[i])
	}
	user.OriginalToken = transform(kumi.PurposeIdpToken, user.OriginalToken)
	user.OriginalRefreshToken = transform(kumi.PurposeIdpToken, user.OriginalRefreshToken)
	for name, value := range user.Properties {
		if isKumiIdpTokenProperty(name) {
			user.Properties[name] = transform(kumi.PurposeIdpToken, value)
		}
	}
}

func (user *User) sealKumiFields() {
	user.transformKumiFields(user.sealKumiUserValue)
}

func (user *User) openKumiFields() {
	user.transformKumiFields(user.openKumiUserValue)
}
