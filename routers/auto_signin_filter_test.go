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
	stdcontext "context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/beego/beego/v2/server/web/context"
	"github.com/beego/beego/v2/server/web/session"
)

// storedSession is a session an earlier request left in the store.
type storedSession struct {
	session.Store
	values map[interface{}]interface{}
}

func (s storedSession) Get(_ stdcontext.Context, key interface{}) interface{} { return s.values[key] }

func runAutoSigninFilter(req *http.Request, stored session.Store) (*context.Context, *httptest.ResponseRecorder) {
	recorder := httptest.NewRecorder()
	ctx := context.NewContext()
	ctx.Reset(recorder, req)
	ctx.Input.CruSession = (&lazySessionProvider{}).newLazySessionStore("s", stored)
	AutoSigninFilter(ctx)
	return ctx, recorder
}

func expectAnonymous(t *testing.T, name string, ctx *context.Context, recorder *httptest.ResponseRecorder) {
	t.Helper()
	if owner, user := getSubject(ctx); owner != "anonymous" || user != "anonymous" {
		t.Errorf("%s signed in %s/%s", name, owner, user)
	}
	if recorder.Body.Len() != 0 || len(recorder.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("%s was answered by the filter: %q, %v", name, recorder.Body, recorder.Header())
	}
}

// TestNoCredentialOfTheURLOrOfAFormSignsIn sends every credential to every route of the engine. The test has no
// database, so a route that looked one up would panic.
func TestNoCredentialOfTheURLOrOfAFormSignsIn(t *testing.T) {
	credentials := map[string]url.Values{
		"a password":                 {"username": {"acme/ana"}, "password": {"correct horse battery"}},
		"an access token":            {"access_token": {"token"}},
		"an access token of Casdoor": {"accessToken": {"token"}},
		"a client secret":            {"clientId": {"acme.app"}, "clientSecret": {"secret"}},
		"an access key":              {"accessKey": {"key"}, "accessSecret": {"secret"}},
	}
	for name, values := range credentials {
		for _, path := range kumiProtocolPaths {
			inURL := httptest.NewRequest(http.MethodGet, path+"?"+values.Encode(), nil)
			ctx, recorder := runAutoSigninFilter(inURL, nil)
			expectAnonymous(t, name+" in the URL of "+path, ctx, recorder)

			inForm := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
			inForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			ctx, recorder = runAutoSigninFilter(inForm, nil)
			expectAnonymous(t, name+" in a form to "+path, ctx, recorder)
		}
	}
}

func TestTheCookieOfASessionSignsNobodyIn(t *testing.T) {
	for _, path := range kumiProtocolPaths {
		stored := storedSession{values: map[interface{}]interface{}{"username": "acme/ana", "aud": "acme.console", "impersonateUser": "acme/bia"}}
		ctx, recorder := runAutoSigninFilter(httptest.NewRequest(http.MethodGet, path, nil), stored)
		expectAnonymous(t, "the cookie on "+path, ctx, recorder)
	}
}

// TestTheSubjectOfARequestStaysInTheRequest keeps the session of an Authorization header out of the store.
func TestTheSubjectOfARequestStaysInTheRequest(t *testing.T) {
	ctx, recorder := runAutoSigninFilter(httptest.NewRequest(http.MethodGet, "/api/userinfo", nil), nil)
	setSessionUser(ctx, "acme/ana")
	if owner, user := getSubject(ctx); owner != "acme" || user != "ana" {
		t.Fatalf("subject = %s/%s", owner, user)
	}
	if store := ctx.Input.CruSession.(*lazySessionStore); store.base != nil || len(recorder.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("the session was stored: %+v, %v", store.base, recorder.Header())
	}
}
