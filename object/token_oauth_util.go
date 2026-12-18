// Copyright 2024 The Casdoor Authors. All Rights Reserved.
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
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kumi-blocks/kagi/i18n"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/util"
	"github.com/xorm-io/core"
)

const (
	hourSeconds          = int(time.Hour / time.Second)
	InvalidRequest       = "invalid_request"
	InvalidClient        = "invalid_client"
	InvalidGrant         = "invalid_grant"
	UnauthorizedClient   = "unauthorized_client"
	UnsupportedGrantType = "unsupported_grant_type"
	InvalidScope         = "invalid_scope"
	InvalidTarget        = "invalid_target"
	EndpointError        = "endpoint_error"
)

type Code struct {
	Message string `xorm:"varchar(100)" json:"message"`
	Code    string `xorm:"varchar(100)" json:"code"`
}

// IsCodeResponseType answers whether the authorization request asks for a code, the only response type Kumi serves:
// the implicit and hybrid flows, which return tokens from the authorization endpoint, are gone (ADR 31)
func IsCodeResponseType(responseType string) bool {
	return responseType == "code"
}

// IsSessionAuthFresh tells whether signing in with an existing session satisfies the prompt and
// max_age parameters of an authorization request: prompt=login and a max_age older than the time the
// user entered credentials (authTime, 0 if unknown) require entering them again
func IsSessionAuthFresh(prompt string, maxAge string, authTime int64) bool {
	if util.InSlice(strings.Fields(prompt), "login") {
		return false
	}

	seconds, err := strconv.ParseInt(maxAge, 10, 64)
	if err != nil {
		return true
	}
	return authTime != 0 && time.Now().Unix()-authTime <= seconds
}

type TokenWrapper struct {
	AccessToken  string `json:"access_token"`
	IdToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

type TokenError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// DPoPConfirmation holds the DPoP key confirmation claim (RFC 9449).
type DPoPConfirmation struct {
	JKT string `json:"jkt"`
}

type IntrospectionResponse struct {
	Active    bool              `json:"active"`
	Scope     string            `json:"scope,omitempty"`
	ClientId  string            `json:"client_id,omitempty"`
	Username  string            `json:"username,omitempty"`
	TokenType string            `json:"token_type,omitempty"`
	Exp       int64             `json:"exp,omitempty"`
	Iat       int64             `json:"iat,omitempty"`
	Nbf       int64             `json:"nbf,omitempty"`
	Sub       string            `json:"sub,omitempty"`
	Aud       []string          `json:"aud,omitempty"`
	Iss       string            `json:"iss,omitempty"`
	Jti       string            `json:"jti,omitempty"`
	Cnf       *DPoPConfirmation `json:"cnf,omitempty"` // RFC 9449 DPoP key binding
}

// ValidateResourceURI validates that the resource parameter is a valid absolute URI
// according to RFC 8707 Section 2
func ValidateResourceURI(resource string) error {
	if resource == "" {
		return nil // empty resource is allowed (backward compatibility)
	}

	parsedURL, err := url.Parse(resource)
	if err != nil {
		return fmt.Errorf("resource must be a valid URI")
	}

	// RFC 8707: The resource parameter must be an absolute URI
	if !parsedURL.IsAbs() {
		return fmt.Errorf("resource must be an absolute URI")
	}

	return nil
}

// pkceChallenge returns the base64-URL-encoded SHA256 hash of verifier, per RFC 7636
func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(sum[:])
}

// IsGrantTypeValid checks if grantType is allowed in the current application.
// authorization_code is allowed by default.
func IsGrantTypeValid(method string, grantTypes []string) bool {
	if !kumi.IsGrantAllowed(method) {
		return false
	}
	if method == "authorization_code" {
		return true
	}
	for _, m := range grantTypes {
		if m == method {
			return true
		}
	}
	return false
}

func isScopeSubset(scope string, grantedScope string) bool {
	granted := strings.Fields(grantedScope)
	for _, s := range strings.Fields(scope) {
		if !util.InSlice(granted, s) {
			return false
		}
	}
	return true
}

// isRegexScope returns true if the scope string contains regex metacharacters.
func isRegexScope(scope string) bool {
	return strings.ContainsAny(scope, ".*+?^${}()|[]\\")
}

// IsScopeValidAndExpand expands any regex patterns in the space-separated scope string
// against the application's configured scopes. Literal scopes are kept as-is
// after verifying they exist in the allowed list. Regex scopes are matched
// against every allowed scope name; all matches replace the pattern.
// If the application has no defined scopes, the original scope string is
// returned unchanged (backward-compatible behaviour).
// Returns the expanded scope string and whether the scope is valid.
func IsScopeValidAndExpand(scope string, application *Application) (string, bool) {
	if len(application.Scopes) == 0 || scope == "" {
		return scope, true
	}

	allowedNames := make([]string, 0, len(application.Scopes))
	allowedSet := make(map[string]bool, len(application.Scopes))
	for _, s := range application.Scopes {
		allowedNames = append(allowedNames, s.Name)
		allowedSet[s.Name] = true
	}

	seen := make(map[string]bool)
	var expanded []string

	for _, s := range strings.Fields(scope) {
		// Try exact match first.
		if allowedSet[s] {
			if !seen[s] {
				seen[s] = true
				expanded = append(expanded, s)
			}
			continue
		}

		// Not an exact match – if it looks like a regex, try pattern matching.
		if !isRegexScope(s) {
			return "", false
		}

		// Treat as regex pattern – must be a valid regex and match ≥ 1 scope.
		re, err := regexp.Compile("^" + s + "$")
		if err != nil {
			return "", false
		}

		matched := false
		for _, name := range allowedNames {
			if re.MatchString(name) {
				matched = true
				if !seen[name] {
					seen[name] = true
					expanded = append(expanded, name)
				}
			}
		}
		if !matched {
			return "", false
		}
	}

	return strings.Join(expanded, " "), true
}

// IsScopeValid checks whether all space-separated scopes in the scope string
// are defined in the application's Scopes list (including regex expansion).
// If the application has no defined scopes, every scope is considered valid
// (backward-compatible behaviour).
func IsScopeValid(scope string, application *Application) bool {
	_, ok := IsScopeValidAndExpand(scope, application)
	return ok
}

func ExpireToken(token *Token) (bool, error) {
	token.ExpiresIn = 0
	affected, err := ormer.Engine.ID(core.PK{token.Owner, token.Name}).Cols("expires_in").Update(token)
	if err != nil {
		return false, err
	}

	// the tokens refreshed without rotation share the refresh token, it ends with all of them
	if token.RefreshTokenHash != "" {
		_, err = ormer.Engine.Where("refresh_token_hash = ? and expires_in > 0", token.RefreshTokenHash).Cols("expires_in").Update(&Token{ExpiresIn: 0})
		if err != nil {
			return false, err
		}
	}

	return affected != 0, nil
}

// RevokeToken expires the client's access or refresh token (RFC 7009), an unknown token or one of another client is left alone
func RevokeToken(application *Application, clientSecret string, tokenValue string, tokenTypeHint string) (*TokenError, error) {
	token, err := GetTokenByTokenValue(tokenValue, tokenTypeHint)
	if err != nil {
		return nil, err
	}

	if token == nil || token.Owner != application.Owner || token.Application != application.Name {
		return nil, nil
	}

	isClientAuthenticated := util.InSlice(clientAuthenticatedGrantTypes, token.GrantType) || token.GrantType == "client_credentials"
	if clientSecret == "" && isClientAuthenticated && token.CodeChallenge == "" {
		return &TokenError{
			Error:            InvalidClient,
			ErrorDescription: "client_secret is required",
		}, nil
	}

	if token.ExpiresIn <= 0 {
		return nil, nil
	}

	_, err = ExpireToken(token)
	return nil, err
}

func CheckOAuthLogin(clientId string, responseType string, redirectUri string, scope string, state string, nonce string, lang string) (string, *Application, error) {
	if !IsCodeResponseType(responseType) {
		return fmt.Sprintf(i18n.Translate(lang, "token:Grant_type: %s is not supported in this application"), responseType), nil, nil
	}

	application, err := GetApplicationByClientId(clientId)
	if err != nil {
		return "", nil, err
	}

	if application == nil {
		return i18n.Translate(lang, "token:Invalid client_id"), nil, nil
	}

	if !application.IsOAuthRedirectUriValid(redirectUri) {
		return fmt.Sprintf(i18n.Translate(lang, "token:Redirect URI: %s doesn't exist in the allowed Redirect URI list"), redirectUri), application, nil
	}

	if !IsScopeValid(scope, application) {
		return i18n.Translate(lang, "token:Invalid scope"), application, nil
	}

	// Mask application for /api/get-app-login
	application.ClientSecret = ""
	return "", application, nil
}

func checkOAuthCodeUser(user *User, application *Application, lang string) (string, error) {
	if user.IsDeleted {
		return i18n.Translate(lang, "check:The user has been deleted and cannot be used to sign in, please contact the administrator"), nil
	}

	isUserOfApplication, err := IsUserOfApplication(user, application)
	if err != nil {
		return "", err
	}
	if !isUserOfApplication {
		return i18n.Translate(lang, "auth:Unauthorized operation"), nil
	}
	return "", nil
}

func GetOAuthCode(userId string, clientId string, provider string, signinMethod string, responseType string, redirectUri string, scope string, state string, nonce string, challenge string, resource string, sessionId string, authTime int64, host string, lang string, authMethods ...string) (*Code, error) {
	user, err := GetUser(userId)
	if err != nil {
		return nil, err
	}

	if user == nil {
		return &Code{
			Message: fmt.Sprintf("general:The user: %s doesn't exist", userId),
			Code:    "",
		}, nil
	}
	if user.IsForbidden {
		return &Code{
			Message: "error: the user is forbidden to sign in, please contact the administrator",
			Code:    "",
		}, nil
	}

	msg, application, err := CheckOAuthLogin(clientId, responseType, redirectUri, scope, state, nonce, lang)
	if err != nil {
		return nil, err
	}

	if msg != "" {
		return &Code{
			Message: msg,
			Code:    "",
		}, nil
	}

	// Kumi (ADR 31): a code is issued only bound to a PKCE challenge
	if challenge == "" || challenge == "null" {
		return &Code{
			Message: "code_challenge is required",
			Code:    "",
		}, nil
	}

	msg, err = checkOAuthCodeUser(user, application, lang)
	if err != nil {
		return nil, err
	}
	if msg != "" {
		return &Code{
			Message: msg,
			Code:    "",
		}, nil
	}

	scope = GetConsentedScope(user, application, scope)

	// Expand regex/wildcard scopes to concrete scope names.
	expandedScope, ok := IsScopeValidAndExpand(scope, application)
	if !ok {
		return &Code{
			Message: i18n.Translate(lang, "token:Invalid scope"),
			Code:    "",
		}, nil
	}
	scope = expandedScope

	// Validate resource parameter (RFC 8707)
	if err := ValidateResourceURI(resource); err != nil {
		return &Code{
			Message: err.Error(),
			Code:    "",
		}, nil
	}

	err = ExtendUserWithRolesAndPermissions(user)
	if err != nil {
		return nil, err
	}

	code := util.GenerateAuthorizationCode()
	options := jwtTokenOptions{AuthTime: authTime, WithAtHash: true, SessionId: sessionId, AuthMethods: authMethods}
	accessToken, refreshToken, idToken, tokenName, err := generateJwtTokenWithOptions(application, user, provider, signinMethod, nonce, scope, resource, host, options)
	if err != nil {
		return nil, err
	}

	// Kumi (ADR 31): refused here, before the code goes out, so no refused token is ever written
	if tokenError := buildKumiTokenTargetError(accessToken, resource); tokenError != nil {
		return &Code{
			Message: tokenError.ErrorDescription,
			Code:    "",
		}, nil
	}

	token := &Token{
		Owner:         application.Owner,
		Name:          tokenName,
		CreatedTime:   util.GetCurrentTime(),
		Application:   application.Name,
		Organization:  user.Owner,
		User:          user.Name,
		Code:          code,
		AccessToken:   accessToken,
		RefreshToken:  refreshToken,
		IdToken:       idToken,
		ExpiresIn:     int(application.ExpireInHours * float64(hourSeconds)),
		Scope:         scope,
		TokenType:     "Bearer",
		CodeChallenge: challenge,
		CodeIsUsed:    false,
		CodeExpireIn:  time.Now().Add(time.Minute * 5).Unix(),
		Resource:      resource,
		SessionId:     sessionId,
	}
	_, err = AddToken(token)
	if err != nil {
		return nil, err
	}

	return &Code{
		Message: "",
		Code:    token.Code,
	}, nil
}

func RefreshToken(application *Application, grantType string, refreshToken string, scope string, clientId string, clientSecret string, resource string, host string, dpopProof string, dpopPath string, clientIp string) (interface{}, error) {
	if grantType != "refresh_token" {
		return &TokenError{
			Error:            UnsupportedGrantType,
			ErrorDescription: "grant_type should be refresh_token",
		}, nil
	}

	var err error
	if application == nil {
		application, err = GetApplicationByClientId(clientId)
		if err != nil {
			return nil, err
		}

		if application == nil {
			return &TokenError{
				Error:            InvalidClient,
				ErrorDescription: "client_id is invalid",
			}, nil
		}
	}

	if tokenError := checkKumiTokenIssuance(application); tokenError != nil {
		return tokenError, nil
	}

	// check whether the refresh token is valid, and has not expired.
	token, err := GetTokenByRefreshToken(refreshToken)
	if err != nil || token == nil {
		return &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: "refresh token is invalid or revoked",
		}, nil
	}

	if tokenError := checkRefreshClientSecret(application, token, clientSecret); tokenError != nil {
		return tokenError, nil
	}

	// check if the token has been invalidated (e.g., by SSO logout)
	if token.ExpiresIn <= 0 {
		return &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: "refresh token is expired",
		}, nil
	}

	// The refresh token must belong to the authenticated client, exactly as the
	// authorization_code exchange checks it. Without this a client may present a
	// refresh token issued to a different application and, together with the
	// audience restore below, mint a token carrying another grant's resource.
	if application.Name != token.Application {
		return &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("the token is for wrong application (client_id), application.Name: [%s], token.Application: [%s]", application.Name, token.Application),
		}, nil
	}

	// RFC 8707: the refreshed token must keep the audience of the original grant.
	// The client MAY repeat the resource parameter; when it does, it has to match.
	// Kumi (ADR 16 D2): a grant without a resource refreshes into a token for one resource, and the family stays
	// without one
	if resource != "" && resource != token.Resource && token.Resource != "" {
		return &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("resource parameter does not match the original grant, expected: [%s], got: [%s]", token.Resource, resource),
		}, nil
	}
	grantResource := token.Resource
	if resource == "" {
		resource = token.Resource
	}

	dpopJkt, tokenError := getRefreshDPoPJkt(token, dpopProof, host, dpopPath)
	if tokenError != nil {
		return tokenError, nil
	}

	cert, err := getCertByApplication(application)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("cert: %s cannot be found", application.Cert),
		}, nil
	}

	var oldTokenScope string
	var oldTokenSubject string
	if application.TokenFormat == "JWT-Standard" {
		oldToken, err := ParseStandardJwtToken(refreshToken, cert)
		if err != nil {
			return &TokenError{
				Error:            InvalidGrant,
				ErrorDescription: fmt.Sprintf("parse refresh token error: %s", err.Error()),
			}, nil
		}
		oldTokenScope = oldToken.Scope
		oldTokenSubject = oldToken.Subject
	} else {
		oldToken, err := ParseJwtToken(refreshToken, cert)
		if err != nil {
			return &TokenError{
				Error:            InvalidGrant,
				ErrorDescription: fmt.Sprintf("parse refresh token error: %s", err.Error()),
			}, nil
		}
		oldTokenScope = oldToken.Scope
		oldTokenSubject = oldToken.Subject
	}

	if scope == "" {
		scope = oldTokenScope
	} else if !isScopeSubset(scope, oldTokenScope) {
		return &TokenError{
			Error:            InvalidScope,
			ErrorDescription: "the requested scope exceeds the scope of the original grant",
		}, nil
	}

	// generate a new token
	user, err := getUser(token.Organization, token.User)
	if err != nil {
		return nil, err
	}
	// a token issued before its user was renamed still has the old name, the
	// subject is the user's ID, which a rename keeps
	if user == nil && oldTokenSubject != "" {
		user, err = GetUserByUserId(token.Organization, oldTokenSubject)
		if err != nil {
			return nil, err
		}
	}
	if user == nil {
		return &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("the user: %s doesn't exist", util.GetId(token.Organization, token.User)),
		}, nil
	}

	if tokenError := getInactiveUserTokenError(user); tokenError != nil {
		return tokenError, nil
	}

	// Kumi (ADR 32): a person refreshes only from the networks of the tenant's console allowlist; the console's BFF
	// is a trusted proxy that forwards the browser's IP
	if user.Type != "application" {
		tokenError, err := checkKumiIpAllowlist(user.Owner, IpAllowlistConsole, clientIp)
		if err != nil || tokenError != nil {
			return tokenError, err
		}
	}

	// a user removed from the external users or groups of the application can no longer refresh
	isUserOfApplication, err := IsUserOfApplication(user, application)
	if err != nil {
		return nil, err
	}
	if !isUserOfApplication {
		return &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("the user: %s is not allowed to sign in to the application: %s", user.GetId(), application.Name),
		}, nil
	}

	err = ExtendUserWithRolesAndPermissions(user)
	if err != nil {
		return nil, err
	}

	newAccessToken, newRefreshToken, newIdToken, tokenName, err := generateJwtTokenWithOptions(application, user, "", "", "", scope, resource, host, jwtTokenOptions{RefreshScope: oldTokenScope, SessionId: token.SessionId, Actor: token.GetActor(), DPoPJkt: dpopJkt, AuthMethods: readKumiTokenAuthMethods(token.AccessToken)})
	if err != nil {
		return &TokenError{
			Error:            EndpointError,
			ErrorDescription: fmt.Sprintf("generate jwt token error: %s", err.Error()),
		}, nil
	}

	// refused before the rotation, so the grant survives a resource its user holds no scope of
	if tokenError := buildKumiIssuedTokenError(newAccessToken, resource); tokenError != nil {
		return tokenError, nil
	}

	// without rotation the refresh token is handed back as is and keeps its own expiry, so the
	// processes sharing it (e.g. the parallel jobs of a CLI) don't revoke it for one another
	if application.DisableRefreshRotation {
		newRefreshToken = refreshToken
	}

	newToken := &Token{
		Owner:        application.Owner,
		Name:         tokenName,
		CreatedTime:  util.GetCurrentTime(),
		Application:  application.Name,
		Organization: user.Owner,
		User:         user.Name,
		Code:         util.GenerateAuthorizationCode(),
		AccessToken:  newAccessToken,
		RefreshToken: newRefreshToken,
		IdToken:      newIdToken,
		ExpiresIn:    int(application.ExpireInHours * float64(hourSeconds)),
		Scope:        scope,
		TokenType:    "Bearer",
		Resource:     grantResource,
		GrantType:    token.GrantType,
		// the refreshed token of a public client can be refreshed again without the client secret
		CodeChallenge: token.CodeChallenge,
		// the refreshed token stays bound to the login session that minted the original one
		SessionId: token.SessionId,
		Actor:     token.Actor,
	}
	_, err = AddToken(newToken)
	if err != nil {
		return nil, err
	}

	// Apply DPoP binding to the refreshed token if a DPoP proof was provided.
	if dpopJkt != "" {
		newToken.TokenType = "DPoP"
		newToken.DPoPJkt = dpopJkt
		if err = updateTokenDPoP(newToken); err != nil {
			return nil, err
		}
	}

	// the access token of the earlier refresh may still be in use by another sharer of the
	// refresh token, it expires on its own
	if !application.DisableRefreshRotation {
		_, err = DeleteToken(token)
		if err != nil {
			return nil, err
		}
	}

	tokenWrapper := &TokenWrapper{
		AccessToken:  newToken.AccessToken,
		IdToken:      newToken.IdToken,
		RefreshToken: newToken.RefreshToken,
		TokenType:    newToken.TokenType,
		ExpiresIn:    newToken.ExpiresIn,
		Scope:        readKumiGrantedScope(newToken.AccessToken, newToken.Scope),
	}
	return tokenWrapper, nil
}

// clientAuthenticatedGrantTypes mark the tokens of a client that authenticated with its secret,
// their refresh tokens are of no use without the secret either
var clientAuthenticatedGrantTypes = []string{"authorization_code"}

func checkRefreshClientSecret(application *Application, token *Token, clientSecret string) *TokenError {
	// a token of PKCE was got without the client secret, by a public client that has none (like RevokeToken)
	if clientSecret == "" && (!util.InSlice(clientAuthenticatedGrantTypes, token.GrantType) || token.CodeChallenge != "") {
		return nil
	}

	if application.ClientSecret != clientSecret {
		return &TokenError{
			Error:            InvalidClient,
			ErrorDescription: "client_secret is invalid",
		}
	}
	return nil
}

func ValidateJwtAssertion(clientAssertion string, application *Application, host string) (bool, *Claims, error) {
	_, originBackend := getOriginFromHost(host)

	clientCert, err := getCert(application.Owner, application.ClientCert)
	if err != nil {
		return false, nil, err
	}
	if clientCert == nil {
		return false, nil, fmt.Errorf("client certificate is not configured for application: [%s]", application.GetId())
	}

	claims, err := ParseJwtToken(clientAssertion, clientCert)
	if err != nil {
		return false, nil, err
	}

	// RFC 7523 3: the issuer is the client ID, a redirect URI of the application is still taken as before
	if claims.Issuer != application.ClientId && !slices.Contains(application.RedirectUris, claims.Issuer) {
		return false, nil, nil
	}

	// RFC 7523 3: the audience is the token endpoint or the issuer of the authorization server
	audiences := []string{fmt.Sprintf("%s/api/login/oauth/access_token", originBackend)}
	if issuer, err := GetOidcIssuerByApplication(host, application); err == nil && issuer != "" {
		audiences = append(audiences, issuer)
	}
	if !slices.ContainsFunc(claims.Audience, func(audience string) bool { return slices.Contains(audiences, audience) }) {
		return false, nil, nil
	}

	return true, claims, nil
}

func ValidateClientAssertion(clientAssertion string, clientId string, host string) (bool, *Application, error) {
	// the subject of an external workload token is not a client ID, so the client_id of the request wins
	if clientId == "" {
		token, err := ParseJwtTokenWithoutValidation(clientAssertion)
		if err != nil {
			return false, nil, err
		}

		clientId, err = token.Claims.GetSubject()
		if err != nil {
			return false, nil, err
		}
	}

	application, err := GetApplicationByClientId(clientId)
	if err != nil {
		return false, nil, err
	}
	if application == nil {
		return false, nil, fmt.Errorf("application not found for client: [%s]", clientId)
	}

	credential, _, err := validateFederatedToken(application, clientAssertion, host)
	if err != nil {
		return false, application, err
	}
	if credential != nil {
		return true, application, nil
	}

	ok, _, err := ValidateJwtAssertion(clientAssertion, application, host)
	if err != nil {
		return false, application, err
	}
	if !ok {
		return false, application, nil
	}

	return true, application, nil
}
