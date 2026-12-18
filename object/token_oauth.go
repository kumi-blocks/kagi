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
	"fmt"
	"time"

	"github.com/kumi-blocks/kagi/util"
)

// GetOAuthToken serves the token endpoint. Kumi issues tokens only by authorization_code with PKCE, refresh_token and
// client_credentials (ADR 31); every other grant answers unsupported_grant_type.
func GetOAuthToken(grantType string, clientId string, clientSecret string, code string, verifier string, scope string, host string, refreshToken string, clientAssertion string, clientAssertionType string, resource string, dpopProof string, clientIp string) (interface{}, error) {
	var (
		application *Application
		err         error
		ok          bool
	)

	if clientAssertionType == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		ok, application, err = ValidateClientAssertion(clientAssertion, clientId, host)
		if err != nil {
			return nil, err
		}

		if !ok || application == nil {
			return &TokenError{
				Error:            InvalidClient,
				ErrorDescription: "client_assertion is invalid",
			}, nil
		}

		clientSecret = application.ClientSecret
		clientId = application.ClientId
	} else {
		application, err = GetApplicationByClientId(clientId)
		if err != nil {
			return nil, err
		}
	}

	if application == nil {
		return &TokenError{
			Error:            InvalidClient,
			ErrorDescription: "client_id is invalid",
		}, nil
	}

	if tokenError := checkKumiTokenIssuance(application); tokenError != nil {
		return tokenError, nil
	}
	if tokenError := checkKumiResource(resource); tokenError != nil {
		return tokenError, nil
	}

	// Check if grantType is allowed in the current application
	if !IsGrantTypeValid(grantType, application.GrantTypes) {
		return &TokenError{
			Error:            UnsupportedGrantType,
			ErrorDescription: fmt.Sprintf("grant_type: %s is not supported in this application", grantType),
		}, nil
	}

	// RFC 9449: the DPoP proof is checked before the grant, so that a bad proof doesn't use up the authorization code
	dpopJkt := ""
	if dpopProof != "" && grantType != "refresh_token" {
		dpopJkt, err = ValidateDPoPProof(dpopProof, "POST", GetDPoPHtu(host, "/api/login/oauth/access_token"), "")
		if err != nil {
			return &TokenError{
				Error:            "invalid_dpop_proof",
				ErrorDescription: err.Error(),
			}, nil
		}
	}

	var token *Token
	var tokenError *TokenError
	switch grantType {
	case "authorization_code":
		token, tokenError, err = GetAuthorizationCodeToken(application, clientSecret, code, verifier, resource, dpopJkt)
	case "client_credentials":
		token, tokenError, err = GetClientCredentialsToken(application, clientSecret, scope, resource, dpopJkt, host, clientIp)
	case "refresh_token":
		return RefreshToken(application, grantType, refreshToken, scope, clientId, clientSecret, resource, host, dpopProof, "/api/login/oauth/access_token", clientIp)
	default:
		return &TokenError{
			Error:            UnsupportedGrantType,
			ErrorDescription: fmt.Sprintf("grant_type: %s is not supported", grantType),
		}, nil
	}

	if err != nil {
		return nil, err
	}

	if tokenError != nil {
		return tokenError, nil
	}

	if dpopJkt != "" && token.DPoPJkt == "" {
		if err = bindTokenToDPoPKey(application, token, dpopJkt); err != nil {
			return nil, err
		}
	}
	token.CodeIsUsed = true

	_, err = updateUsedByCode(token)
	if err != nil {
		return nil, err
	}

	tokenWrapper := &TokenWrapper{
		AccessToken:  token.AccessToken,
		IdToken:      token.IdToken,
		RefreshToken: token.RefreshToken,
		TokenType:    token.TokenType,
		ExpiresIn:    token.ExpiresIn,
		Scope:        readKumiGrantedScope(token.AccessToken, token.Scope),
	}

	return tokenWrapper, nil
}

// GetAuthorizationCodeToken handles the Authorization Code Grant flow. dpopJkt is the thumbprint of the request's DPoP
// proof, which a code whose token carries a money scope needs.
func GetAuthorizationCodeToken(application *Application, clientSecret string, code string, verifier string, resource string, dpopJkt string) (*Token, *TokenError, error) {
	if code == "" {
		return nil, &TokenError{
			Error:            InvalidRequest,
			ErrorDescription: "authorization code should not be empty",
		}, nil
	}

	token, err := getTokenByCode(code)
	if err != nil {
		return nil, nil, err
	}

	if token == nil {
		return nil, &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("authorization code: [%s] is invalid", code),
		}, nil
	}

	if token.CodeIsUsed {
		// anti replay attacks
		return nil, &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("authorization code has been used for token: [%s]", token.GetId()),
		}, nil
	}

	// Kumi (ADR 31): the code grant goes only with PKCE
	if token.CodeChallenge == "" {
		return nil, &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: "the authorization code was issued without a PKCE challenge",
		}, nil
	}
	if challengeAnswer := pkceChallenge(verifier); challengeAnswer != token.CodeChallenge {
		return nil, &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: "code_verifier does not match the code_challenge",
		}, nil
	}

	// with PKCE the client secret can be empty, but if it is provided, it must be accurate
	if clientSecret != "" && application.ClientSecret != clientSecret {
		return nil, &TokenError{
			Error:            InvalidClient,
			ErrorDescription: fmt.Sprintf("client_secret is invalid for application: [%s]", application.GetId()),
		}, nil
	}

	if application.Name != token.Application {
		return nil, &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("the token is for wrong application (client_id), application.Name: [%s], token.Application: [%s]", application.Name, token.Application),
		}, nil
	}

	// RFC 8707: Validate resource parameter matches the one in the authorization request
	if resource != token.Resource {
		return nil, &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("resource parameter does not match authorization request, expected: [%s], got: [%s]", token.Resource, resource),
		}, nil
	}

	nowUnix := time.Now().Unix()
	if nowUnix > token.CodeExpireIn {
		// code must be used within 5 minutes
		return nil, &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("authorization code has expired, nowUnix: [%s], token.CodeExpireIn: [%s]", time.Unix(nowUnix, 0).Format(time.RFC3339), time.Unix(token.CodeExpireIn, 0).Format(time.RFC3339)),
		}, nil
	}

	// Kumi (ADR 16 D3): refused before the code is used up, so the client can redeem it again with a proof
	if tokenError := buildKumiMoneyBindingError(token.AccessToken, dpopJkt); tokenError != nil {
		return nil, tokenError, nil
	}

	claimed, err := claimAuthorizationCode(token.Code)
	if err != nil {
		return nil, nil, err
	}
	if !claimed {
		return nil, &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: fmt.Sprintf("authorization code has been used for token: [%s]", token.GetId()),
		}, nil
	}

	if clientSecret != "" {
		token.GrantType = "authorization_code"
	}
	return token, nil, nil
}

// GetClientCredentialsToken handles the Client Credentials Grant flow.
func GetClientCredentialsToken(application *Application, clientSecret string, scope string, resource string, dpopJkt string, host string, clientIp string) (*Token, *TokenError, error) {
	if application.ClientSecret != clientSecret {
		return nil, &TokenError{
			Error:            InvalidClient,
			ErrorDescription: "client_secret is invalid",
		}, nil
	}
	// Kumi (ADR 32): an app gets a token only from the networks of the tenant's api allowlist
	if tokenError, err := checkKumiIpAllowlist(application.Organization, IpAllowlistApi, clientIp); err != nil || tokenError != nil {
		return nil, tokenError, err
	}
	if err := ValidateResourceURI(resource); err != nil {
		return nil, &TokenError{
			Error:            InvalidTarget,
			ErrorDescription: err.Error(),
		}, nil
	}
	return getApplicationToken(application, scope, resource, dpopJkt, host, "client_credentials")
}

// getApplicationToken mints the token of the application itself, resource is the RFC 8707 resource indicator to bind it to
// and dpopJkt the thumbprint of the DPoP key it is born bound to (RFC 9449)
func getApplicationToken(application *Application, scope string, resource string, dpopJkt string, host string, grantType string) (*Token, *TokenError, error) {
	expandedScope, ok := IsScopeValidAndExpand(scope, application)
	if !ok {
		return nil, &TokenError{
			Error:            InvalidScope,
			ErrorDescription: "the requested scope is invalid or not defined in the application",
		}, nil
	}
	scope = expandedScope
	nullUser := &User{
		Owner: application.Owner,
		Id:    application.GetId(),
		Name:  application.Name,
		Type:  "application",
	}

	accessToken, _, _, tokenName, err := generateJwtTokenWithOptions(application, nullUser, "", "", "", scope, resource, host, jwtTokenOptions{DPoPJkt: dpopJkt})
	if err != nil {
		return nil, &TokenError{
			Error:            EndpointError,
			ErrorDescription: fmt.Sprintf("generate jwt token error: %s", err.Error()),
		}, nil
	}
	// Kumi (ADR 31): refused before the write, like the refresh
	if tokenError := buildKumiIssuedTokenError(accessToken, resource); tokenError != nil {
		return nil, tokenError, nil
	}
	tokenType := "Bearer"
	if dpopJkt != "" {
		tokenType = "DPoP"
	}
	token := &Token{
		Owner:        application.Owner,
		Name:         tokenName,
		CreatedTime:  util.GetCurrentTime(),
		Application:  application.Name,
		Organization: application.Organization,
		User:         nullUser.Name,
		Code:         util.GenerateAuthorizationCode(),
		AccessToken:  accessToken,
		ExpiresIn:    int(application.ExpireInHours * float64(hourSeconds)),
		Scope:        scope,
		TokenType:    tokenType,
		DPoPJkt:      dpopJkt,
		GrantType:    grantType,
		Resource:     resource,
		CodeIsUsed:   true,
	}
	_, err = AddToken(token)
	if err != nil {
		return nil, nil, err
	}

	return token, nil, nil
}

func getInactiveUserTokenError(user *User) *TokenError {
	if !user.IsForbidden && !user.IsDeleted {
		return nil
	}

	if user.PendingApproval && !user.IsDeleted {
		return &TokenError{
			Error:            InvalidGrant,
			ErrorDescription: "the user is waiting for the administrator's approval",
		}
	}

	return &TokenError{
		Error:            InvalidGrant,
		ErrorDescription: "the user is forbidden to sign in, please contact the administrator",
	}
}

// GetTokenByUser mints a token for the given user (Implicit flow helper).
func GetTokenByUser(application *Application, user *User, scope string, nonce string, sessionId string, host string) (*Token, error) {
	return GetTokenByUserWithAuth(application, user, scope, nonce, sessionId, host, 0, false, "")
}

// GetTokenByUserWithAuth mints the tokens an implicit flow returns from the authorization endpoint:
// authTime is when the user entered credentials, withAtHash is set when the access token is
// returned together with the ID token, resource is the RFC 8707 resource indicator to bind the token to
func GetTokenByUserWithAuth(application *Application, user *User, scope string, nonce string, sessionId string, host string, authTime int64, withAtHash bool, resource string) (*Token, error) {
	err := ExtendUserWithRolesAndPermissions(user)
	if err != nil {
		return nil, err
	}

	options := jwtTokenOptions{AuthTime: authTime, WithAtHash: withAtHash, SessionId: sessionId}
	accessToken, refreshToken, idToken, tokenName, err := generateJwtTokenWithOptions(application, user, "", "", nonce, scope, resource, host, options)
	if err != nil {
		return nil, err
	}

	token := &Token{
		Owner:        application.Owner,
		Name:         tokenName,
		CreatedTime:  util.GetCurrentTime(),
		Application:  application.Name,
		Organization: user.Owner,
		User:         user.Name,
		Code:         util.GenerateAuthorizationCode(),
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		IdToken:      idToken,
		ExpiresIn:    int(application.ExpireInHours * float64(hourSeconds)),
		Scope:        scope,
		TokenType:    "Bearer",
		CodeIsUsed:   true,
		Resource:     resource,
		SessionId:    sessionId,
	}
	_, err = AddToken(token)
	if err != nil {
		return nil, err
	}

	return token, nil
}

func GetAccessTokenByUser(user *User, host string) (string, error) {
	application, err := GetApplicationByUser(user)
	if err != nil {
		return "", err
	}
	if application == nil {
		return "", fmt.Errorf("the application for user %s is not found", user.Id)
	}

	token, err := GetTokenByUser(application, user, "profile", "", "", host)
	if err != nil {
		return "", err
	}

	return token.AccessToken, nil
}
