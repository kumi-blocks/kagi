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
	"errors"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kumi-blocks/kagi/kumi"
)

// readKumiAuthMethods answers the amr of the tokens of user: nil for an application, which has no person behind
// it, and never nil for a person, so a person's token always carries amr (ADR 16 D4)
func readKumiAuthMethods(user *User, methods []string) []string {
	if user == nil || user.Type == "application" {
		return nil
	}
	if methods == nil {
		return []string{}
	}
	return methods
}

// readKumiMfaPolicy answers the kumi_mfa of a person's token, the policy of its tenant when the token is issued or
// refreshed: optional only when the organization turned the second factor off (ADR 32), never for the emergency access
// of a tenant that requires SSO, which always proves it (ADR 34). An app's token has none.
func readKumiMfaPolicy(user *User) (string, error) {
	if user == nil || user.Type == "application" {
		return "", nil
	}
	org, err := getOrganization("admin", user.Owner)
	if err != nil {
		return "", err
	}
	if org != nil && !org.IsMfaRequired() && !(user.BreakGlass && org.SsoPolicy == kumi.SSOPolicyRequired) {
		return kumi.MFAPolicyOptional, nil
	}
	return kumi.MFAPolicyRequired, nil
}

// readKumiSubject answers the sub of the tokens of user: the client_id for an application, which acts for no resource
// owner (RFC 9068 section 2.2), so every reader tells an app from a person by sub == client_id (ADR 25)
func readKumiSubject(application *Application, user *User) string {
	if user.Type == "application" {
		return application.ClientId
	}
	return user.Id
}

// readKumiCaller answers the kumi_caller of the tokens of user, the only place that decides who calls (ADR 42)
func readKumiCaller(application *Application, user *User) (string, error) {
	if user.Type == "application" {
		return kumi.BuildAppCaller(application.KumiService, application.KumiConnection, application.Organization)
	}
	return kumi.BuildPersonCaller(user.Owner, application.Organization), nil
}

// readKumiTokenAuthentication answers the amr and the auth_time of an access token the fork issued, for its refresh: a
// refresh authenticates nobody, so it keeps how and when the person did (ADR 40)
func readKumiTokenAuthentication(accessToken string) ([]string, int64) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(accessToken, claims); err != nil {
		return nil, 0
	}
	return kumi.ReadAuthMethods(claims), kumi.ReadAuthTime(claims)
}

// buildKumiRefreshOptions answers what the tokens of a refresh keep of the grant's token
func buildKumiRefreshOptions(token *Token, grantScope string, dpopJkt string) jwtTokenOptions {
	authMethods, authTime := readKumiTokenAuthentication(token.AccessToken)
	return jwtTokenOptions{
		RefreshScope: grantScope, SessionId: token.SessionId, Actor: token.GetActor(), DPoPJkt: dpopJkt, AuthMethods: authMethods, AuthTime: authTime,
	}
}

func checkKumiResource(resource string) *TokenError {
	if _, err := kumi.ReadResourceAudience(resource); err != nil {
		return &TokenError{Error: InvalidTarget, ErrorDescription: err.Error()}
	}
	return nil
}

func buildKumiIssuedTokenError(accessToken string, resource string) *TokenError {
	return buildKumiTokenError(accessToken, func(claims jwt.MapClaims) error { return kumi.CheckIssuedToken(claims, resource) })
}

// buildKumiTokenTargetError refuses, at the authorize step, a code whose access token has no scope of the resource
func buildKumiTokenTargetError(accessToken string, resource string) *TokenError {
	return buildKumiTokenError(accessToken, func(claims jwt.MapClaims) error { return kumi.CheckTokenTarget(claims, resource) })
}

// buildKumiMoneyBindingError refuses to redeem a code whose access token carries a money scope without a DPoP proof
// of thumbprint jkt, before the code is used up
func buildKumiMoneyBindingError(accessToken string, jkt string) *TokenError {
	return buildKumiTokenError(accessToken, func(claims jwt.MapClaims) error { return kumi.CheckMoneyBinding(claims, jkt) })
}

func buildKumiTokenError(accessToken string, check func(claims jwt.MapClaims) error) *TokenError {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(accessToken, claims); err != nil {
		return &TokenError{Error: EndpointError, ErrorDescription: "the issued access token is unreadable"}
	}
	err := check(claims)
	switch {
	case errors.Is(err, kumi.ErrInvalidTarget):
		return &TokenError{Error: InvalidTarget, ErrorDescription: err.Error()}
	case err != nil:
		return &TokenError{Error: InvalidRequest, ErrorDescription: err.Error()}
	default:
		return nil
	}
}
