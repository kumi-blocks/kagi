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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beego/beego/v2/server/web/context"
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
		"/organizations", "/applications/admin/app-built-in", "/", "/signup", "/swagger/index.html",
		"/api/get-email-and-phone", "/api/get-email-and-phone?organization=built-in&username=admin", "/api/get-ldaps", "/api/add-ldap",
		"/cas/admin/app/serviceValidate", "/scim/v2/Users", "/.well-known/webfinger", "/.well-known/app/openid-configuration",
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

func TestKumiSurfaceLetsTheProtocolAndTheLoginPagesThrough(t *testing.T) {
	paths := []string{
		"/api/login/oauth/access_token", "/api/userinfo", "/.well-known/openid-configuration", "/.well-known/access-token-jwks",
		"/api/login", "/api/get-app-login", "/api/set-password", "/api/mfa/setup/initiate",
		"/login", "/login/oauth/authorize", "/callback", "/update-password/app", "/assets/index.js", "/favicon.ico",
		"/forget", "/forget/tenant-console",
	}
	for _, path := range paths {
		recorder := runKumiSurfaceFilter(httptest.NewRequest(http.MethodGet, path, nil), nil)
		if recorder.Code != http.StatusOK || recorder.Body.Len() != 0 {
			t.Errorf("%s was answered by the filter: %d", path, recorder.Code)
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

func TestKumiLoginPagesRefuseTokensAndKeys(t *testing.T) {
	for _, path := range []string{"/api/get-account", "/api/set-password"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer eyJ")
		recorder := httptest.NewRecorder()
		ctx := context.NewContext()
		ctx.Reset(recorder, req)
		if !refuseKumiNonSessionCredential(ctx) || recorder.Code != http.StatusUnauthorized {
			t.Errorf("%s with a bearer token was not refused", path)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/login/oauth/introspect", nil)
	req.Header.Set("Authorization", "Bearer eyJ")
	ctx := context.NewContext()
	ctx.Reset(httptest.NewRecorder(), req)
	if refuseKumiNonSessionCredential(ctx) {
		t.Fatal("the protocol endpoint was refused")
	}
}
