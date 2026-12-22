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

package routers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/beego/beego/v2/server/web"
	"github.com/beego/beego/v2/server/web/context"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/object"
)

func runKumiSurfaceFilter(req *http.Request, api http.Handler) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	ctx := context.NewContext()
	ctx.Reset(recorder, req)
	NewKumiSurfaceFilter(api)(ctx)
	return recorder
}

func TestKumiSurfaceHidesTheIdentityProviderAdministration(t *testing.T) {
	paths := []string{
		"/api/get-users", "/api/add-organization", "/api/update-application", "/api/add-provider", "/api/get-certs",
		"/api/get-user", "/api/update-user", "/api/grant-consent", "/api/signup", "/api/get-organizations",
		"/organizations", "/applications/admin/app-built-in", "/signup", "/swagger/index.html", "/init-admin", "/result", "/result/app",
		"/api/get-init-admin-status",
		"/api/get-email-and-phone", "/api/get-email-and-phone?organization=built-in&username=admin", "/api/get-ldaps", "/api/add-ldap",
		"/cas/admin/app/serviceValidate", "/scim/v2/Users", "/.well-known/webfinger", "/.well-known/app/openid-configuration",
		"/api/forward-auth", "/caswaf-handler",
		"/files/x", "/assets/../conf/app.conf",
	}
	for _, path := range paths {
		for _, withSession := range []bool{false, true} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			if withSession {
				req.AddCookie(&http.Cookie{Name: "casdoor_session_id", Value: "s"})
			}
			if got := runKumiSurfaceFilter(req, nil).Code; got != http.StatusNotFound {
				t.Errorf("%s (session %v) = %d, want 404", path, withSession, got)
			}
		}
	}
}

func TestKumiSurfaceLetsOnlyTheProtocolThrough(t *testing.T) {
	paths := []string{
		"/api/login/oauth/access_token", "/api/login/oauth/revoke", "/api/userinfo", "/.well-known/openid-configuration",
		"/.well-known/access-token-jwks",
	}
	for _, path := range paths {
		recorder := runKumiSurfaceFilter(httptest.NewRequest(http.MethodGet, path, nil), nil)
		if recorder.Code != http.StatusOK || recorder.Body.Len() != 0 {
			t.Errorf("%s was answered by the filter: %d", path, recorder.Code)
		}
	}
}

func TestKumiSurfaceNamesTheSpanOfAProtocolPath(t *testing.T) {
	for path, want := range map[string]string{
		"/api/login/oauth/access_token": "POST /api/login/oauth/access_token",
		"/api/get-users":                "",
	} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		runKumiSurfaceFilter(req, nil)
		if req.Pattern != want {
			t.Errorf("%s: pattern = %q, want %q", path, req.Pattern, want)
		}
	}
}

func TestKumiSurfaceServesNoLoginPage(t *testing.T) {
	paths := []string{
		"/", "/login", "/login/4417fd65-3ac9-40d8-b26a-3f85bd036b39", "/login/oauth/authorize", "/callback", "/captcha",
		"/mfa/setup", "/update-password", "/update-password/app", "/forget", "/forget/tenant-console", "/assets/index.js",
		"/favicon.ico", "/favicon.svg", "/manifest.webmanifest", "/robots.txt",
		"/api/login", "/api/logout", "/api/get-account", "/api/get-app-login", "/api/get-application", "/api/get-default-application",
		"/api/callback", "/api/set-password", "/api/get-captcha", "/api/get-captcha-status", "/api/verify-captcha",
		"/api/send-verification-code", "/api/verify-code", "/api/webauthn/signin/begin", "/api/mfa/setup/initiate",
		"/api/check-user-password", "/api/get-user-application", "/api/get-email-and-phone?organization=acme&username=ana",
	}
	for _, path := range paths {
		if got := runKumiSurfaceFilter(httptest.NewRequest(http.MethodGet, path, nil), nil).Code; got != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", path, got)
		}
	}
}

func TestKumiSurfaceServesTheKagiAPI(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	if got := runKumiSurfaceFilter(httptest.NewRequest(http.MethodGet, "/v1/apps", nil), api).Code; got != http.StatusTeapot {
		t.Fatalf("/v1/apps = %d", got)
	}
	if got := runKumiSurfaceFilter(httptest.NewRequest(http.MethodGet, "/v1/apps", nil), nil).Code; got != http.StatusNotFound {
		t.Fatalf("/v1/apps without the API = %d", got)
	}
}

func TestKumiSurfaceHidesTheBuiltInOrganization(t *testing.T) {
	paths := []string{
		"/api/login/oauth/access_token?client_id=app-built-in", "/api/userinfo?organization=built-in",
		"/.well-known/openid-configuration?id=admin/built-in",
	}
	for _, path := range paths {
		if got := runKumiSurfaceFilter(httptest.NewRequest(http.MethodGet, path, nil), nil).Code; got != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", path, got)
		}
	}
	recorder := runKumiSurfaceFilter(httptest.NewRequest(http.MethodGet, "/api/login/oauth/access_token?client_id=app-built-in-x", nil), nil)
	if recorder.Code != http.StatusOK || recorder.Body.Len() != 0 {
		t.Errorf("a client named like the built-in app was answered by the filter: %d", recorder.Code)
	}
}

func TestKumiDiscoveryAdvertisesOnlyTheServedEndpoints(t *testing.T) {
	discovery := object.GetOidcDiscovery("kagi.test", "")
	for _, endpoint := range []string{
		discovery.TokenEndpoint, discovery.UserinfoEndpoint, discovery.JwksUri, discovery.IntrospectionEndpoint, discovery.RevocationEndpoint,
	} {
		u, err := url.Parse(endpoint)
		if err != nil || !isKumiProtocolPath(u.Path) {
			t.Errorf("discovery advertises %q, which the engine does not serve", endpoint)
		}
	}

	raw, err := json.Marshal(discovery)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"authorization_endpoint", "end_session_endpoint", "response_modes_supported", "request_object_signing_alg_values_supported",
		"authorization_response_iss_parameter_supported",
	} {
		if _, ok := fields[field]; ok {
			t.Errorf("discovery advertises %s = %v", field, fields[field])
		}
	}
	if fields["request_parameter_supported"] != false || fields["request_uri_parameter_supported"] != false {
		t.Errorf("request objects advertised: %v, %v", fields["request_parameter_supported"], fields["request_uri_parameter_supported"])
	}
}

// TestKumiDeclaresEveryRouteOfTheIdentityProvider compares the open routes of ADR 42 with the ones the engine registers.
func TestKumiDeclaresEveryRouteOfTheIdentityProvider(t *testing.T) {
	InitAPI()
	registered := map[string]bool{}
	for _, route := range web.BeeApp.Handlers.GetAllControllerInfo() {
		for method := range route.GetMethod() {
			registered[strings.TrimSpace(strings.TrimPrefix(method, "*")+" "+route.GetPattern())] = true
		}
	}
	declared := kumi.ListOpenRoutes()
	for pattern := range registered {
		if _, ok := declared[pattern]; !ok {
			t.Errorf("%s says nothing about who may call it", pattern)
		}
	}
	for pattern := range declared {
		if !registered[pattern] {
			t.Errorf("%s is declared and not served", pattern)
		}
	}
}
