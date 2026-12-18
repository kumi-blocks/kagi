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
	"testing"
)

func TestKumiIdProvidersAreOidcGoogleAndEntra(t *testing.T) {
	directory := "8c6a1f2e-9d3b-4c5a-a1e2-3f4b5c6d7e8f"
	for _, info := range []*ProviderInfo{
		{Type: "Custom", Issuer: "https://idp.kumi.test"},
		{Type: "Google"},
		{Type: "AzureAD", DirectoryId: directory},
	} {
		info.ClientId, info.ClientSecret = "client", "secret"
		provider, err := GetIdProvider(info, "https://kagi.test/callback")
		if err != nil || provider == nil {
			t.Fatalf("GetIdProvider(%s) = %v, %v, want a provider", info.Type, provider, err)
		}
	}

	for _, info := range []*ProviderInfo{
		{Type: "GitHub"},
		{Type: "WeChat"},
		{Type: "Custom Flexible"},
		{Type: "Okta"},
		{Type: "Custom"},
		{Type: "AzureAD"},
		{Type: "AzureAD", DirectoryId: "common"},
		{Type: "AzureAD", DirectoryId: "contoso.onmicrosoft.com"},
	} {
		provider, err := GetIdProvider(info, "https://kagi.test/callback")
		if err == nil {
			t.Fatalf("GetIdProvider(%+v) = %v, want it refused", info, provider)
		}
	}
}
