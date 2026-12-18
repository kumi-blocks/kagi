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

package idp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/kumi-blocks/kagi/util"
	"golang.org/x/oauth2"
)

type OidcDiscovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JwksUri               string   `json:"jwks_uri"`
	EndSessionEndpoint    string   `json:"end_session_endpoint"`
	ScopesSupported       []string `json:"scopes_supported"`
}

func GetOidcDiscovery(issuer string) (*OidcDiscovery, error) {
	return getOidcDiscovery(issuer, &http.Client{Timeout: 10 * time.Second})
}

func GetOidcDiscoveryByAdmin(issuer string, isGlobalAdmin bool) (*OidcDiscovery, error) {
	if isGlobalAdmin {
		return GetOidcDiscovery(issuer)
	}
	return getOidcDiscovery(issuer, util.NewInternetOnlyHttpClient(10*time.Second))
}

func getOidcDiscovery(issuer string, client *http.Client) (*OidcDiscovery, error) {
	issuer = strings.TrimSuffix(strings.TrimSpace(issuer), "/")
	if issuer == "" {
		return nil, fmt.Errorf("the issuer is empty")
	}
	if !strings.HasPrefix(issuer, "http://") && !strings.HasPrefix(issuer, "https://") {
		issuer = fmt.Sprintf("https://%s", issuer)
	}

	issuer = strings.TrimSuffix(issuer, "/.well-known/openid-configuration")
	discoveryUrl := fmt.Sprintf("%s/.well-known/openid-configuration", issuer)

	resp, err := client.Get(discoveryUrl)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to get OIDC discovery from: %s, status: %d", discoveryUrl, resp.StatusCode)
	}

	discovery := &OidcDiscovery{}
	err = json.Unmarshal(data, discovery)
	if err != nil {
		return nil, fmt.Errorf("failed to parse OIDC discovery from: %s, error: %v", discoveryUrl, err)
	}

	if discovery.AuthorizationEndpoint == "" || discovery.TokenEndpoint == "" {
		return nil, fmt.Errorf("the OIDC discovery from: %s doesn't contain the required endpoints", discoveryUrl)
	}

	// OpenID Connect Discovery 1.0 section 4.3: the issuer answered must be the one asked
	if strings.TrimSuffix(discovery.Issuer, "/") != issuer {
		return nil, fmt.Errorf("the OIDC discovery from: %s names the issuer: %q, not %q", discoveryUrl, discovery.Issuer, issuer)
	}

	return discovery, nil
}

type OidcIdProvider struct {
	CustomIdProvider
}

// The fixed issuers of the google and microsoft types, whose id tokens go through the same OIDC client (ADR 34)
var (
	googleIssuer          = "https://accounts.google.com"
	microsoftIssuerFormat = "https://login.microsoftonline.com/%s/v2.0"
)

var directoryIdPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// NewOidcIdProvider builds the OIDC client of a provider of Kagi's types: the issuer and endpoints of a Custom or OIDC
// provider, Google's issuer, or the issuer of the customer's Microsoft directory, which is required, as "common" or
// "organizations" would take an account of any directory
func NewOidcIdProvider(idpInfo *ProviderInfo, redirectUrl string) (*OidcIdProvider, error) {
	idp := &OidcIdProvider{}
	idp.Config = &oauth2.Config{
		ClientID:     idpInfo.ClientId,
		ClientSecret: idpInfo.ClientSecret,
		RedirectURL:  redirectUrl,
		Scopes:       []string{"openid", "email", "profile"},
		Endpoint: oauth2.Endpoint{
			AuthURL:  idpInfo.AuthURL,
			TokenURL: idpInfo.TokenURL,
		},
	}
	idp.UserInfoURL = idpInfo.UserInfoURL
	idp.UserMapping = idpInfo.UserMapping
	idp.CodeVerifier = idpInfo.CodeVerifier
	idp.State = idpInfo.State
	idp.Nonce = idpInfo.Nonce

	switch idpInfo.Type {
	case "Google":
		idp.Kind, idp.Issuer, idp.HostedDomain = ProviderKindGoogle, googleIssuer, idpInfo.HostedDomain
		idp.Config.Endpoint = oauth2.Endpoint{}
		idp.UserInfoURL = ""
	case "AzureAD":
		if !directoryIdPattern.MatchString(idpInfo.DirectoryId) {
			return nil, fmt.Errorf("the Microsoft provider needs the ID of the customer's directory")
		}
		idp.Kind, idp.DirectoryId = ProviderKindMicrosoft, idpInfo.DirectoryId
		idp.Issuer = fmt.Sprintf(microsoftIssuerFormat, idpInfo.DirectoryId)
		idp.Config.Endpoint = oauth2.Endpoint{}
		idp.UserInfoURL = ""
	case "Custom", "OIDC":
		idp.Kind, idp.Issuer = ProviderKindOIDC, strings.TrimSuffix(idpInfo.Issuer, "/")
		if idp.Issuer == "" {
			return nil, fmt.Errorf("the OIDC provider needs its issuer")
		}
	default:
		return nil, fmt.Errorf("OAuth provider type: %s is not supported", idpInfo.Type)
	}
	return idp, nil
}

// resolveEndpoints fills the missing endpoints and the jwks_uri from the issuer's OIDC discovery document
func (idp *OidcIdProvider) resolveEndpoints() error {
	if idp.Config.Endpoint.AuthURL != "" && idp.Config.Endpoint.TokenURL != "" && idp.JwksURI != "" {
		return nil
	}

	discovery, err := getOidcDiscovery(idp.Issuer, idp.getHttpClient())
	if err != nil {
		return err
	}
	if discovery.JwksUri == "" {
		return fmt.Errorf("the OIDC discovery of: %s has no jwks_uri", idp.Issuer)
	}

	if idp.Config.Endpoint.AuthURL == "" {
		idp.Config.Endpoint.AuthURL = discovery.AuthorizationEndpoint
	}
	if idp.Config.Endpoint.TokenURL == "" {
		idp.Config.Endpoint.TokenURL = discovery.TokenEndpoint
	}
	if idp.UserInfoURL == "" && idp.Kind == ProviderKindOIDC {
		idp.UserInfoURL = discovery.UserinfoEndpoint
	}
	idp.JwksURI = discovery.JwksUri
	return nil
}

// GetAuthUrl answers where the browser goes to sign in: the code flow with state, nonce and a S256 PKCE challenge,
// the email as login_hint, and the domain as the hint of google (hd) and microsoft (domain_hint)
func (idp *OidcIdProvider) GetAuthUrl(loginHint string) (string, error) {
	if idp.State == "" || idp.Nonce == "" || idp.CodeVerifier == "" {
		return "", fmt.Errorf("the authorization request needs a state, a nonce and a PKCE code verifier")
	}
	if err := idp.resolveEndpoints(); err != nil {
		return "", err
	}

	options := []oauth2.AuthCodeOption{
		oauth2.S256ChallengeOption(idp.CodeVerifier),
		oauth2.SetAuthURLParam("nonce", idp.Nonce),
	}
	if loginHint != "" {
		options = append(options, oauth2.SetAuthURLParam("login_hint", loginHint))
	}
	_, domain, _ := strings.Cut(loginHint, "@")
	switch {
	case idp.Kind == ProviderKindGoogle && idp.HostedDomain != "":
		options = append(options, oauth2.SetAuthURLParam("hd", idp.HostedDomain))
	case idp.Kind == ProviderKindMicrosoft && domain != "":
		options = append(options, oauth2.SetAuthURLParam("domain_hint", domain))
	}
	return idp.Config.AuthCodeURL(idp.State, options...), nil
}

func (idp *OidcIdProvider) GetToken(code string) (*oauth2.Token, error) {
	err := idp.resolveEndpoints()
	if err != nil {
		return nil, err
	}
	return idp.CustomIdProvider.GetToken(code)
}

func (idp *OidcIdProvider) GetUserInfo(token *oauth2.Token) (*UserInfo, error) {
	err := idp.resolveEndpoints()
	if err != nil {
		return nil, err
	}
	return idp.CustomIdProvider.GetUserInfo(token)
}
