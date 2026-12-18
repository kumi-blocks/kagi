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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func startDiscoveryServer(t *testing.T, answerIssuer func(self string) string) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": answerIssuer(server.URL), "authorization_endpoint": server.URL + "/authorize",
			"token_endpoint": server.URL + "/token", "userinfo_endpoint": server.URL + "/userinfo",
		})
	}))
	t.Cleanup(server.Close)
	return server
}

func TestOidcDiscoveryAnswersTheEndpointsOfTheIssuerAsked(t *testing.T) {
	server := startDiscoveryServer(t, func(self string) string { return self + "/" })
	for _, asked := range []string{server.URL, server.URL + "/", server.URL + "/.well-known/openid-configuration"} {
		discovery, err := GetOidcDiscovery(asked)
		if err != nil {
			t.Fatalf("%s: %v", asked, err)
		}
		if discovery.TokenEndpoint != server.URL+"/token" || discovery.UserinfoEndpoint != server.URL+"/userinfo" {
			t.Fatalf("discovery = %+v", discovery)
		}
	}
}

func TestOidcDiscoveryRefusesAnotherIssuer(t *testing.T) {
	server := startDiscoveryServer(t, func(string) string { return "https://attacker.test" })
	if _, err := GetOidcDiscovery(server.URL); err == nil || !strings.Contains(err.Error(), "names the issuer") {
		t.Fatalf("err = %v", err)
	}
}

func TestOidcDiscoveryRefusesAnIssuerThatDoesNotAnswer(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	if _, err := GetOidcDiscovery(server.URL); err == nil || !strings.Contains(err.Error(), "status: 404") {
		t.Fatalf("err = %v", err)
	}
	if _, err := GetOidcDiscoveryByAdmin(server.URL, false); err == nil {
		t.Fatal("an issuer on a private network is refused unless asked for")
	}
}
