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

	"github.com/markbates/goth"
)

func TestKumiIdProvidersAreOidcGoogleAndEntra(t *testing.T) {
	for _, providerType := range []string{"Custom", "Custom Flexible", "Google", "AzureAD"} {
		provider, err := GetIdProvider(&ProviderInfo{Type: providerType, ClientId: "client", ClientSecret: "secret"}, "https://kagi.test/callback")
		if err != nil || provider == nil {
			t.Fatalf("GetIdProvider(%s) = %v, %v, want a provider", providerType, provider, err)
		}
	}

	for _, providerType := range []string{"GitHub", "WeChat", "Facebook", "Apple", "Okta", "Casdoor", "Steam", "Twitter", "Telegram"} {
		provider, err := GetIdProvider(&ProviderInfo{Type: providerType, ClientId: "client", ClientSecret: "secret"}, "https://kagi.test/callback")
		if err == nil {
			t.Fatalf("GetIdProvider(%s) = %v, want it refused", providerType, provider)
		}
	}
}

func TestKumiGothEmailIsVerifiedOnlyByTheClaim(t *testing.T) {
	cases := []struct {
		name string
		user goth.User
		want bool
	}{
		{"no email", goth.User{RawData: map[string]interface{}{"email_verified": true}}, false},
		{"claim true", goth.User{Email: "a@kumi.test", RawData: map[string]interface{}{"email_verified": true}}, true},
		{"claim as text", goth.User{Email: "a@kumi.test", RawData: map[string]interface{}{"verified": "true"}}, true},
		{"claim false", goth.User{Email: "a@kumi.test", RawData: map[string]interface{}{"email_verified": false}}, false},
		{"no claim", goth.User{Email: "a@kumi.test"}, false},
	}
	for _, c := range cases {
		if got := isGothEmailVerified(c.user); got != c.want {
			t.Errorf("%s: isGothEmailVerified = %v, want %v", c.name, got, c.want)
		}
	}
}
