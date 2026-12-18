// Copyright 2022 The Casdoor Authors. All Rights Reserved.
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

package idp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

type CustomIdProvider struct {
	Client *http.Client
	Config *oauth2.Config

	UserInfoURL  string
	TokenURL     string
	AuthURL      string
	Issuer       string
	JwksURI      string
	UserMapping  map[string]string
	Scopes       []string
	CodeVerifier string
	State        string
	// Nonce is the one the authorization request sent, which the id token must carry back
	Nonce string
	// Kind is the type of provider: oidc, google or microsoft (ADR 34)
	Kind string
	// HostedDomain is the verified domain a google id token must name in hd
	HostedDomain string
	// DirectoryId is the customer's directory a microsoft id token must name in tid
	DirectoryId string
}

// A token or userinfo URL with {name} placeholders is filled in instead of following OAuth 2.0, for providers whose
// requests use other parameter names, e.g. appid and secret, or need fields of the token response
var urlParamPattern = regexp.MustCompile(`\{([a-zA-Z_][a-zA-Z0-9_]*)\}`)

func isUrlTemplate(rawUrl string) bool {
	return urlParamPattern.MatchString(rawUrl)
}

func fillUrlTemplate(rawUrl string, getValue func(name string) string) string {
	return urlParamPattern.ReplaceAllStringFunc(rawUrl, func(match string) string {
		return url.QueryEscape(getValue(match[1 : len(match)-1]))
	})
}

func NewCustomIdProvider(idpInfo *ProviderInfo, redirectUrl string) *CustomIdProvider {
	idp := &CustomIdProvider{}

	idp.Config = &oauth2.Config{
		ClientID:     idpInfo.ClientId,
		ClientSecret: idpInfo.ClientSecret,
		RedirectURL:  redirectUrl,
		Endpoint: oauth2.Endpoint{
			AuthURL:  idpInfo.AuthURL,
			TokenURL: idpInfo.TokenURL,
		},
	}
	idp.UserInfoURL = idpInfo.UserInfoURL
	idp.UserMapping = idpInfo.UserMapping

	idp.CodeVerifier = idpInfo.CodeVerifier
	idp.State = idpInfo.State
	return idp
}

func (idp *CustomIdProvider) SetHttpClient(client *http.Client) {
	idp.Client = client
}

// GetToken redeems the code at the provider, always with the PKCE verifier of the authorization request (ADR 34)
func (idp *CustomIdProvider) GetToken(code string) (*oauth2.Token, error) {
	if idp.CodeVerifier == "" {
		return nil, fmt.Errorf("the PKCE code verifier is required")
	}
	if isUrlTemplate(idp.Config.Endpoint.TokenURL) {
		return idp.getTokenFromUrlTemplate(code)
	}

	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, idp.getHttpClient())
	return idp.Config.Exchange(ctx, code, oauth2.VerifierOption(idp.CodeVerifier))
}

// getTokenFromUrlTemplate posts the query of the filled token URL as the form body, so the secret stays out of URLs
func (idp *CustomIdProvider) getTokenFromUrlTemplate(code string) (*oauth2.Token, error) {
	values := map[string]string{
		"clientId":     idp.Config.ClientID,
		"clientSecret": idp.Config.ClientSecret,
		"code":         code,
		"redirectUri":  idp.Config.RedirectURL,
		"codeVerifier": idp.CodeVerifier,
		"state":        idp.State,
	}
	tokenUrl := fillUrlTemplate(idp.Config.Endpoint.TokenURL, func(name string) string { return values[name] })
	endpoint, body, _ := strings.Cut(tokenUrl, "?")

	resp, err := idp.Client.Post(endpoint, "application/x-www-form-urlencoded", strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	var raw map[string]interface{}
	err = json.Unmarshal(data, &raw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse the token response: %s", string(data))
	}

	accessToken := toStringValue(raw["access_token"])
	if accessToken == "" {
		return nil, fmt.Errorf("no access_token in the token response: %s", string(data))
	}

	token := &oauth2.Token{
		AccessToken:  accessToken,
		TokenType:    toStringValue(raw["token_type"]),
		RefreshToken: toStringValue(raw["refresh_token"]),
	}
	if expiresIn, ok := raw["expires_in"].(float64); ok && expiresIn > 0 {
		token.Expiry = time.Now().Add(time.Duration(expiresIn) * time.Second)
	}
	return token.WithExtra(raw), nil
}

func getNestedValue(data map[string]interface{}, path string) (interface{}, error) {
	keys := strings.Split(path, ".")
	var val interface{} = data

	for _, key := range keys {
		m, ok := val.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("path '%s' is not valid: %s is not a map", path, key)
		}

		val, ok = m[key]
		if !ok {
			return nil, fmt.Errorf("key '%s' not found in path '%s'", key, path)
		}
	}

	return val, nil
}

type CustomUserInfo struct {
	Id          string `mapstructure:"id"`
	Username    string `mapstructure:"username"`
	DisplayName string `mapstructure:"displayName"`
	Email       string `mapstructure:"email"`
	AvatarUrl   string `mapstructure:"avatarUrl"`
	Phone       string `mapstructure:"phone"`
}

// oidcProtocolClaims only matter to the OIDC protocol itself, they are not kept in the user's extra info
var oidcProtocolClaims = map[string]bool{
	"aud":       true,
	"at_hash":   true,
	"auth_time": true,
	"azp":       true,
	"c_hash":    true,
	"exp":       true,
	"iat":       true,
	"jti":       true,
	"nbf":       true,
	"nonce":     true,
	"s_hash":    true,
	"sid":       true,
}

// oidcClaimFallbacks are used when userMapping doesn't cover the user field
var oidcClaimFallbacks = map[string][]string{
	"id":            {"sub"},
	"username":      {"preferred_username", "name", "sub"},
	"displayName":   {"name", "preferred_username"},
	"email":         {"email"},
	"emailVerified": {"email_verified"},
	"phone":         {"phone_number"},
	"phoneVerified": {"phone_number_verified"},
	"avatarUrl":     {"picture"},
}

func toStringValue(value interface{}) string {
	switch v := value.(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	default:
		return ""
	}
}

// flattenClaims turns the merged OIDC claims into a flat string map, so that they can be stored in the user's extra info
func flattenClaims(claims map[string]interface{}) map[string]string {
	res := map[string]string{}
	for k, v := range claims {
		if v == nil || oidcProtocolClaims[k] {
			continue
		}

		s := toStringValue(v)
		if s == "" {
			data, err := json.Marshal(v)
			if err != nil {
				continue
			}
			s = string(data)
		}
		res[k] = s
	}
	return res
}

func (idp *CustomIdProvider) getClaimsFromUserInfoUrl(token *oauth2.Token) (map[string]interface{}, error) {
	userInfoUrl := idp.UserInfoURL
	isTemplate := isUrlTemplate(userInfoUrl)
	if isTemplate {
		userInfoUrl = fillUrlTemplate(userInfoUrl, func(name string) string {
			switch name {
			case "clientId":
				return idp.Config.ClientID
			case "state":
				return idp.State
			}
			return toStringValue(token.Extra(name))
		})
	}

	request, err := http.NewRequest("GET", userInfoUrl, nil)
	if err != nil {
		return nil, err
	}

	if !isTemplate {
		request.Header.Add("Authorization", fmt.Sprintf("Bearer %s", token.AccessToken))
	}
	resp, err := idp.getHttpClient().Do(request)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var dataMap map[string]interface{}
	err = json.Unmarshal(data, &dataMap)
	if err != nil {
		return nil, err
	}
	return dataMap, nil
}

func (idp *CustomIdProvider) mapUserInfo(claims map[string]interface{}) (*UserInfo, error) {
	dataMap := map[string]interface{}{}
	for k, v := range claims {
		dataMap[k] = v
	}

	for k, v := range idp.UserMapping {
		val, err := getNestedValue(claims, v)
		if err != nil {
			continue
		}
		dataMap[k] = val
	}

	getField := func(field string) string {
		if s := toStringValue(dataMap[field]); s != "" {
			return s
		}
		for _, claimName := range oidcClaimFallbacks[field] {
			if s := toStringValue(claims[claimName]); s != "" {
				return s
			}
		}
		return ""
	}

	userInfo := &UserInfo{
		Id:            getField("id"),
		Username:      getField("username"),
		DisplayName:   getField("displayName"),
		Email:         getField("email"),
		EmailVerified: getField("emailVerified") == "true",
		Phone:         getField("phone"),
		PhoneVerified: getField("phoneVerified") == "true",
		AvatarUrl:     getField("avatarUrl"),
	}
	if userInfo.Id == "" {
		return nil, fmt.Errorf("cannot get the user ID from custom provider, please check the \"id\" field in userMapping")
	}
	if userInfo.Username == "" {
		userInfo.Username = userInfo.Id
	}
	return userInfo, nil
}

// idTokenOnlyClaims are taken from the verified id token only: the userinfo answer never sets them (ADR 34)
var idTokenOnlyClaims = map[string]bool{
	"iss": true, "sub": true, "aud": true, "azp": true, "nonce": true, "email": true, "email_verified": true,
	"hd": true, "tid": true, "oid": true, "preferred_username": true,
}

// GetUserInfo reads the person from the id token, whose signature and claims are verified first; the userinfo answer
// only adds the claims the id token does not carry and must name the same subject
func (idp *CustomIdProvider) GetUserInfo(token *oauth2.Token) (*UserInfo, error) {
	rawIdToken, _ := token.Extra("id_token").(string)
	if rawIdToken == "" {
		return nil, fmt.Errorf("id_token not found in token response")
	}
	claims, err := idp.verifyIdToken(rawIdToken)
	if err != nil {
		return nil, err
	}

	if idp.UserInfoURL != "" {
		userInfoClaims, err := idp.getClaimsFromUserInfoUrl(token)
		if err != nil {
			return nil, err
		}
		if sub, ok := userInfoClaims["sub"]; ok && sub != claims["sub"] {
			return nil, fmt.Errorf("the userinfo sub doesn't match the id_token sub")
		}
		for k, v := range userInfoClaims {
			if _, taken := claims[k]; !taken && !idTokenOnlyClaims[k] {
				claims[k] = v
			}
		}
	}

	userInfo, err := idp.mapUserInfo(claims)
	if err != nil {
		return nil, err
	}
	if idp.Kind == ProviderKindMicrosoft {
		userInfo.Id = toStringValue(claims["oid"])
		if userInfo.Id == "" {
			return nil, fmt.Errorf("id_token missing required claim: oid")
		}
	}

	userInfo.Extra = flattenClaims(claims)
	return userInfo, nil
}

const (
	ProviderKindOIDC      = "oidc"
	ProviderKindGoogle    = "google"
	ProviderKindMicrosoft = "microsoft"
)

// idTokenSkew is the clock difference tolerated between the provider and Kagi on exp, iat and nbf
const idTokenSkew = time.Minute

var idTokenSigningMethods = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}

// verifyIdToken checks the id token the way the provider's client must (OpenID Connect Core 3.1.3.7): the signature
// by a key of the issuer's JWKS, iss, aud and azp, exp, iat and nbf with a small skew, the nonce of the request once,
// and for google the hd of the verified domain, for microsoft the tid of the configured directory (ADR 34)
func (idp *CustomIdProvider) verifyIdToken(rawIdToken string) (jwt.MapClaims, error) {
	if idp.Issuer == "" || idp.JwksURI == "" {
		return nil, fmt.Errorf("the provider has no issuer or jwks_uri to verify the id_token")
	}
	if idp.Nonce == "" {
		return nil, fmt.Errorf("the authorization request has no nonce to check the id_token against")
	}

	claims := jwt.MapClaims{}
	parser := jwt.NewParser(jwt.WithValidMethods(idTokenSigningMethods), jwt.WithoutClaimsValidation())
	_, err := parser.ParseWithClaims(rawIdToken, claims, func(token *jwt.Token) (interface{}, error) {
		kid, _ := token.Header["kid"].(string)
		alg, _ := token.Header["alg"].(string)
		return getIssuerKey(idp.getHttpClient(), idp.JwksURI, kid, alg)
	})
	if err != nil {
		return nil, fmt.Errorf("the id_token signature is invalid: %w", err)
	}

	if err = idp.checkIdTokenClaims(claims, time.Now()); err != nil {
		return nil, err
	}
	if err = consumeIdTokenNonce(idp.Issuer, idp.Nonce, readNumericDate(claims["exp"])); err != nil {
		return nil, err
	}
	return claims, nil
}

func (idp *CustomIdProvider) checkIdTokenClaims(claims jwt.MapClaims, now time.Time) error {
	if sub, _ := claims["sub"].(string); sub == "" {
		return fmt.Errorf("id_token missing required claim: sub")
	}
	if iss, _ := claims["iss"].(string); !idp.isIssuerAccepted(iss) {
		return fmt.Errorf("id_token iss: %s doesn't match the issuer: %s", iss, idp.Issuer)
	}

	clientId := idp.Config.ClientID
	audiences, err := claims.GetAudience()
	if err != nil || !slices.Contains(audiences, clientId) {
		return fmt.Errorf("id_token aud doesn't contain the client ID")
	}
	azp, _ := claims["azp"].(string)
	if (len(audiences) > 1 || azp != "") && azp != clientId {
		return fmt.Errorf("id_token azp: %q is not the client ID", azp)
	}

	exp := readNumericDate(claims["exp"])
	if exp.IsZero() || now.After(exp.Add(idTokenSkew)) {
		return fmt.Errorf("id_token has expired or has no exp")
	}
	iat := readNumericDate(claims["iat"])
	if iat.IsZero() || iat.After(now.Add(idTokenSkew)) {
		return fmt.Errorf("id_token has no iat or is issued in the future")
	}
	if nbf := readNumericDate(claims["nbf"]); !nbf.IsZero() && nbf.After(now.Add(idTokenSkew)) {
		return fmt.Errorf("id_token is not valid yet")
	}

	nonce, _ := claims["nonce"].(string)
	if nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(idp.Nonce)) != 1 {
		return fmt.Errorf("id_token nonce doesn't match the authorization request")
	}

	switch idp.Kind {
	case ProviderKindGoogle:
		hd, _ := claims["hd"].(string)
		if idp.HostedDomain == "" || !strings.EqualFold(hd, idp.HostedDomain) {
			return fmt.Errorf("id_token hd: %q is not the verified domain", hd)
		}
	case ProviderKindMicrosoft:
		tid, _ := claims["tid"].(string)
		if idp.DirectoryId == "" || !strings.EqualFold(tid, idp.DirectoryId) {
			return fmt.Errorf("id_token tid: %q is not the configured directory", tid)
		}
	}
	return nil
}

// isIssuerAccepted compares the iss claim with the issuer; Google also signs some id tokens with its issuer without
// the scheme
func (idp *CustomIdProvider) isIssuerAccepted(iss string) bool {
	if iss == "" {
		return false
	}
	if strings.TrimSuffix(iss, "/") == idp.Issuer {
		return true
	}
	return idp.Kind == ProviderKindGoogle && "https://"+iss == idp.Issuer
}

func readNumericDate(value interface{}) time.Time {
	switch v := value.(type) {
	case float64:
		return time.Unix(int64(v), 0)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return time.Unix(n, 0)
		}
	}
	return time.Time{}
}

func (idp *CustomIdProvider) getHttpClient() *http.Client {
	if idp.Client != nil {
		return idp.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

// usedIdTokenNonces keeps the nonce of each id token taken until the token expires, so that the same id token, or
// another one answered to the same request, is taken once
var (
	usedIdTokenNonces      = map[string]time.Time{}
	usedIdTokenNoncesMutex sync.Mutex
)

func consumeIdTokenNonce(issuer string, nonce string, expiresAt time.Time) error {
	usedIdTokenNoncesMutex.Lock()
	defer usedIdTokenNoncesMutex.Unlock()

	now := time.Now()
	for key, until := range usedIdTokenNonces {
		if now.After(until) {
			delete(usedIdTokenNonces, key)
		}
	}
	key := issuer + "\x00" + nonce
	if _, used := usedIdTokenNonces[key]; used {
		return fmt.Errorf("id_token nonce has already been used")
	}
	usedIdTokenNonces[key] = expiresAt.Add(idTokenSkew)
	return nil
}
