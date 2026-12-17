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
	"strings"

	"github.com/beego/beego/v2/server/web/context"
)

// The Casdoor administration works only by session (ADR 06): outside the OAuth and OIDC protocol endpoints, a
// request that brings an access token, a client secret, an access key or a password is refused, never signed in.
var kumiProtocolPaths = []string{"/api/login/oauth/", "/api/userinfo", "/api/user"}

func isKumiProtocolPath(urlPath string) bool {
	for _, path := range kumiProtocolPaths {
		if urlPath == path || (strings.HasSuffix(path, "/") && strings.HasPrefix(urlPath, path)) {
			return true
		}
	}
	return false
}

func hasKumiNonSessionCredential(ctx *context.Context) bool {
	if ctx.Request.Header.Get("Authorization") != "" || ctx.Request.Header.Get("X-Casdoor-Access-Key") != "" {
		return true
	}
	for _, name := range []string{"accessToken", "access_token", "clientSecret", "accessKey", "accessSecret", "password"} {
		if ctx.Input.Query(name) != "" {
			return true
		}
	}
	return false
}

// refuseKumiNonSessionCredential answers 401 to an administrative request with a credential other than the session
func refuseKumiNonSessionCredential(ctx *context.Context) bool {
	urlPath := ctx.Request.URL.Path
	if !strings.HasPrefix(urlPath, "/api/") || isKumiProtocolPath(urlPath) || !hasKumiNonSessionCredential(ctx) {
		return false
	}
	ctx.Output.SetStatus(http.StatusUnauthorized)
	responseError(ctx, "the Casdoor administration accepts only a session, not a token or a key")
	return true
}
