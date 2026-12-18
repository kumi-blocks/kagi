// Copyright 2026 The Casdoor Authors. All Rights Reserved.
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
	"net/url"
	"strings"

	"github.com/kumi-blocks/kagi/util"
)

// DynamicClientRegistrationRequest represents an RFC 7591 client registration request
type DynamicClientRegistrationRequest struct {
	ClientName              string   `json:"client_name,omitempty"`
	RedirectUris            []string `json:"redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	JwksUri                 string   `json:"jwks_uri,omitempty"`
	ApplicationType         string   `json:"application_type,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
	LogoUri                 string   `json:"logo_uri,omitempty"`
	ClientUri               string   `json:"client_uri,omitempty"`
	PolicyUri               string   `json:"policy_uri,omitempty"`
	TosUri                  string   `json:"tos_uri,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
}

// DynamicClientRegistrationResponse represents an RFC 7591/7592 client registration response
type DynamicClientRegistrationResponse struct {
	ClientId                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientIdIssuedAt        int64    `json:"client_id_issued_at,omitempty"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectUris            []string `json:"redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	JwksUri                 string   `json:"jwks_uri,omitempty"`
	ApplicationType         string   `json:"application_type,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
	LogoUri                 string   `json:"logo_uri,omitempty"`
	ClientUri               string   `json:"client_uri,omitempty"`
	PolicyUri               string   `json:"policy_uri,omitempty"`
	TosUri                  string   `json:"tos_uri,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	RegistrationClientUri   string   `json:"registration_client_uri,omitempty"`
	RegistrationAccessToken string   `json:"registration_access_token,omitempty"`
}

// DcrError represents an RFC 7591/7592 error response
type DcrError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// newDynamicClientApplication builds an application for a client that registers itself, tagged with the way it registered
func newDynamicClientApplication(req *DynamicClientRegistrationRequest, org *Organization, tag string) *Application {
	appName := fmt.Sprintf("%s_%s", tag, util.GetRandomName())

	// Inherit providers, signin methods, and branding from the organization's default application
	// so that DCR-registered apps have a working sign-in method and correct branding out of the box.
	var inheritedProviders []*ProviderItem
	var inheritedSigninMethods []*SigninMethod
	var inheritedLogo, inheritedFooterHtml, inheritedFormCss, inheritedCert, inheritedTokenSigningMethod string
	var inheritedThemeData *ThemeData
	var inheritedSigninItems []*SigninItem
	var inheritedEnableSigninSession, inheritedEnableWebAuthn bool
	defaultApp, err := GetDefaultApplication(util.GetId(org.Owner, org.Name))
	if err == nil && defaultApp != nil {
		inheritedProviders = defaultApp.Providers
		inheritedSigninMethods = defaultApp.SigninMethods
		inheritedCert = defaultApp.Cert
		inheritedTokenSigningMethod = defaultApp.TokenSigningMethod
		inheritedLogo = defaultApp.Logo
		inheritedThemeData = defaultApp.ThemeData
		inheritedFooterHtml = defaultApp.FooterHtml
		inheritedFormCss = defaultApp.FormCss
		inheritedSigninItems = defaultApp.SigninItems
		inheritedEnableSigninSession = defaultApp.EnableSigninSession
		inheritedEnableWebAuthn = defaultApp.EnableWebAuthn
	}

	expireInHours, refreshExpireInHours, cookieExpireInHours := getDcrTokenLifetimes(defaultApp)

	// Create Application object
	// Note: DCR applications are created under "admin" owner by default
	// This can be made configurable in future versions
	return &Application{
		Owner:                "admin",
		Name:                 appName,
		Organization:         org.Name,
		CreatedTime:          util.GetCurrentTime(),
		DisplayName:          req.ClientName,
		Category:             "Agent",
		Type:                 "MCP",
		Scopes:               []*ScopeItem{},
		Logo:                 firstNonEmpty(req.LogoUri, inheritedLogo),
		ThemeData:            inheritedThemeData,
		FooterHtml:           inheritedFooterHtml,
		FormCss:              inheritedFormCss,
		SigninItems:          inheritedSigninItems,
		HomepageUrl:          req.ClientUri,
		ClientId:             util.GenerateClientId(),
		ClientSecret:         util.GenerateClientSecret(),
		RedirectUris:         req.RedirectUris,
		GrantTypes:           req.GrantTypes,
		EnablePassword:       true,
		EnableSignUp:         false,
		DisableSignin:        false,
		EnableSigninSession:  inheritedEnableSigninSession,
		EnableCodeSignin:     true,
		EnableAutoSignin:     false,
		EnableWebAuthn:       inheritedEnableWebAuthn,
		Cert:                 inheritedCert,
		TokenSigningMethod:   inheritedTokenSigningMethod,
		TokenFormat:          org.DefaultTokenFormat,
		TokenFields:          org.DefaultTokenFields,
		ExpireInHours:        expireInHours,
		RefreshExpireInHours: refreshExpireInHours,
		CookieExpireInHours:  cookieExpireInHours,
		FormOffset:           2,
		Tags:                 []string{tag},
		TermsOfUse:           req.TosUri,
		PrivacyPolicy:        req.PolicyUri,
		Providers:            inheritedProviders,
		SigninMethods:        inheritedSigninMethods,

		TokenEndpointAuthMethod: req.TokenEndpointAuthMethod,
	}
}

func getDcrTokenLifetimes(defaultApp *Application) (float64, float64, int64) {
	expireInHours, refreshExpireInHours, cookieExpireInHours := 168.0, 720.0, int64(720)
	if defaultApp == nil {
		return expireInHours, refreshExpireInHours, cookieExpireInHours
	}

	if defaultApp.ExpireInHours > 0 {
		expireInHours = defaultApp.ExpireInHours
	}
	if defaultApp.RefreshExpireInHours > 0 {
		refreshExpireInHours = defaultApp.RefreshExpireInHours
	}
	if defaultApp.CookieExpireInHours > 0 {
		cookieExpireInHours = defaultApp.CookieExpireInHours
	}
	return expireInHours, refreshExpireInHours, cookieExpireInHours
}

var dcrGrantTypes = []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"}

var dcrTokenEndpointAuthMethods = []string{"client_secret_basic", "client_secret_post", "private_key_jwt", "none"}

func checkDcrClientMetadata(req *DynamicClientRegistrationRequest) *DcrError {
	for _, redirectUri := range req.RedirectUris {
		if isScriptUrl(redirectUri) {
			return &DcrError{
				Error:            "invalid_redirect_uri",
				ErrorDescription: fmt.Sprintf("the redirect URI: %s is not allowed", redirectUri),
			}
		}
	}

	for _, uri := range []string{req.LogoUri, req.ClientUri, req.PolicyUri, req.TosUri} {
		if uri != "" && !isHttpUrl(uri) {
			return &DcrError{
				Error:            "invalid_client_metadata",
				ErrorDescription: fmt.Sprintf("the URI: %s must be an http or https URL", uri),
			}
		}
	}

	if req.TokenEndpointAuthMethod != "" && !util.InSlice(dcrTokenEndpointAuthMethods, req.TokenEndpointAuthMethod) {
		return &DcrError{
			Error:            "invalid_client_metadata",
			ErrorDescription: fmt.Sprintf("the token_endpoint_auth_method: %s is not supported", req.TokenEndpointAuthMethod),
		}
	}
	if req.TokenEndpointAuthMethod == "private_key_jwt" && !strings.HasPrefix(req.JwksUri, "https://") {
		return &DcrError{
			Error:            "invalid_client_metadata",
			ErrorDescription: "the token_endpoint_auth_method: private_key_jwt requires a jwks_uri with https",
		}
	}

	grantTypes := []string{}
	for _, grantType := range req.GrantTypes {
		if util.InSlice(dcrGrantTypes, grantType) {
			grantTypes = append(grantTypes, grantType)
		}
	}
	req.GrantTypes = grantTypes
	return nil
}

func isDynamicClient(application *Application) bool {
	return util.InSlice(application.Tags, "dcr") || util.InSlice(application.Tags, cimdTag)
}

func getPrivateKeyJwtCredential(application *Application) *FederatedCredential {
	for _, credential := range application.FederatedCredentials {
		if credential != nil && credential.Issuer == application.ClientId {
			return credential
		}
	}
	return nil
}

// setPrivateKeyJwtCredential trusts the keys at the jwks_uri of a client using private_key_jwt (RFC 7523)
// as a federated credential whose issuer and subject are the client ID, which client_assertion is checked against
func setPrivateKeyJwtCredential(application *Application, req *DynamicClientRegistrationRequest) {
	credentials := []*FederatedCredential{}
	for _, credential := range application.FederatedCredentials {
		if credential != nil && credential.Issuer != application.ClientId {
			credentials = append(credentials, credential)
		}
	}

	if req.TokenEndpointAuthMethod == "private_key_jwt" {
		credentials = append(credentials, &FederatedCredential{
			Issuer:  application.ClientId,
			JwksUri: req.JwksUri,
			Subject: application.ClientId,
		})
	}
	application.FederatedCredentials = credentials
}

func isScriptUrl(rawUrl string) bool {
	u, err := url.Parse(strings.TrimSpace(rawUrl))
	if err != nil {
		return true
	}

	scheme := strings.ToLower(u.Scheme)
	return scheme == "javascript" || scheme == "data" || scheme == "vbscript"
}

func isHttpUrl(rawUrl string) bool {
	u, err := url.Parse(rawUrl)
	if err != nil {
		return false
	}

	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
