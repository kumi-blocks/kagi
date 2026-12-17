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

func runKumiSessionOnlyCheck(t *testing.T, req *http.Request) (bool, int) {
	t.Helper()
	recorder := httptest.NewRecorder()
	ctx := context.NewContext()
	ctx.Reset(recorder, req)
	refused := refuseKumiNonSessionCredential(ctx)
	return refused, recorder.Code
}

func TestKumiAdministrationRefusesEveryCredentialButTheSession(t *testing.T) {
	cases := map[string]func(*http.Request){
		"bearer token":        func(r *http.Request) { r.Header.Set("Authorization", "Bearer eyJ") },
		"dpop token":          func(r *http.Request) { r.Header.Set("Authorization", "DPoP eyJ") },
		"basic client secret": func(r *http.Request) { r.SetBasicAuth("client", "secret") },
		"access key header":   func(r *http.Request) { r.Header.Set("X-Casdoor-Access-Key", "key") },
	}
	for name, setCredential := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/get-users?owner=built-in", nil)
		setCredential(req)
		if refused, status := runKumiSessionOnlyCheck(t, req); !refused || status != http.StatusUnauthorized {
			t.Errorf("%s: refused = %v, status = %d", name, refused, status)
		}
	}
	for _, query := range []string{"accessToken=t", "access_token=t", "clientId=c&clientSecret=s", "accessKey=k&accessSecret=s", "username=built-in/admin&password=p"} {
		req := httptest.NewRequest(http.MethodPost, "/api/update-user?"+query, nil)
		if refused, _ := runKumiSessionOnlyCheck(t, req); !refused {
			t.Errorf("%s was not refused", query)
		}
	}
}

func TestKumiAdministrationLetsTheSessionAndTheProtocolEndpointsThrough(t *testing.T) {
	session := httptest.NewRequest(http.MethodGet, "/api/get-users?owner=built-in", nil)
	session.AddCookie(&http.Cookie{Name: "casdoor_session_id", Value: "s"})
	if refused, _ := runKumiSessionOnlyCheck(t, session); refused {
		t.Fatal("a session request was refused")
	}
	for _, path := range []string{"/api/login/oauth/introspect", "/api/login/oauth/revoke", "/api/login/oauth/refresh_token", "/api/userinfo", "/api/user", "/.well-known/jwks"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer eyJ")
		if refused, _ := runKumiSessionOnlyCheck(t, req); refused {
			t.Errorf("%s was refused", path)
		}
	}
}
