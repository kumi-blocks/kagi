// Copyright 2021 The Casdoor Authors. All Rights Reserved.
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
	"net/http"

	"golang.org/x/oauth2"
)

type UserInfo struct {
	Id          string
	Username    string
	DisplayName string
	UnionId     string
	Email       string
	// EmailVerified reports whether the provider itself vouches for Email.
	// Providers that make no such assertion leave it false.
	EmailVerified bool
	Phone         string
	PhoneVerified bool
	CountryCode   string
	AvatarUrl     string
	Extra         map[string]string
}

type ProviderInfo struct {
	Type         string
	ClientId     string
	ClientSecret string
	HostUrl      string
	RedirectUrl  string
	CodeVerifier string
	State        string
	Nonce        string
	Issuer       string
	HostedDomain string
	DirectoryId  string

	TokenURL    string
	AuthURL     string
	UserInfoURL string
	UserMapping map[string]string
}

type IdProvider interface {
	SetHttpClient(client *http.Client)
	GetToken(code string) (*oauth2.Token, error)
	GetUserInfo(token *oauth2.Token) (*UserInfo, error)
}

// GetIdProvider answers the OIDC client of a provider of the types ADR 31 keeps: the generic OIDC (Custom), Google and
// Microsoft Entra ID (AzureAD)
func GetIdProvider(idpInfo *ProviderInfo, redirectUrl string) (IdProvider, error) {
	return NewOidcIdProvider(idpInfo, redirectUrl)
}
