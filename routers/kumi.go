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
	"net/url"
	"strings"

	"github.com/beego/beego/v2/server/web"
	"github.com/beego/beego/v2/server/web/context"

	"github.com/kumi-blocks/kagi/object"
)

// Kagi exposes one API (ADR 06): its own /v1 and the OAuth and OIDC protocol. The console signs people in through
// /v1 (ADR 30), so the engine serves no login page; everything else of the identity provider, its administration
// included, answers 404 to everyone, with or without a session.
var kumiProtocolPaths = []string{
	"/api/login/oauth/access_token", "/api/login/oauth/refresh_token", "/api/login/oauth/introspect", "/api/login/oauth/revoke",
	"/api/userinfo", "/api/user",
	"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server", "/.well-known/jwks", "/.well-known/access-token-jwks",
}

const (
	kumiAPIPrefix       = "/v1/"
	builtInOrganization = "built-in"
	builtInApplication  = "app-built-in"
	kumiBrandName       = "Kumi"
	kumiBrandFavicon    = "/favicon.svg"
)

func isKumiProtocolPath(urlPath string) bool {
	for _, path := range kumiProtocolPaths {
		if urlPath == path {
			return true
		}
	}
	return false
}

// NewKumiSurfaceFilter serves Kagi's /v1 with api and answers 404 to every path outside the public surface. It
// runs before the identity provider's own filters, so none of them sees a request it is not meant to serve.
func NewKumiSurfaceFilter(api http.Handler) web.FilterFunc {
	return func(ctx *context.Context) {
		urlPath := ctx.Request.URL.Path
		if strings.HasPrefix(urlPath, kumiAPIPrefix) && api != nil {
			api.ServeHTTP(ctx.ResponseWriter, ctx.Request)
			return
		}
		if namesKumiBuiltIn(ctx.Request) || !isKumiProtocolPath(urlPath) {
			http.NotFound(ctx.ResponseWriter, ctx.Request)
		}
	}
}

// namesKumiBuiltIn finds a request for the identity provider's built-in organization or application, in its path
// or in any query value: they hold no Kumi user, so they answer 404 like the rest of the identity provider
func namesKumiBuiltIn(r *http.Request) bool {
	for _, segment := range strings.Split(r.URL.Path, "/") {
		if isKumiBuiltInName(segment) {
			return true
		}
	}
	return namesKumiBuiltInValue(r.URL.Query())
}

func namesKumiBuiltInValue(values url.Values) bool {
	for _, list := range values {
		for _, value := range list {
			for _, part := range strings.Split(value, "/") {
				if isKumiBuiltInName(part) {
					return true
				}
			}
		}
	}
	return false
}

func isKumiBuiltInName(name string) bool {
	return name == builtInOrganization || name == builtInApplication
}

// applyKumiBrandDefaults keeps the tenant's branding (ADR 14 §3) and fills what it leaves empty with Kumi's, never
// with the organization's display name, which is the tenant id (ADR 19)
func applyKumiBrandDefaults(cookie *OrganizationThemeCookie, application *object.Application) {
	cookie.DisplayName = application.Title
	if cookie.DisplayName == "" {
		cookie.DisplayName = kumiBrandName
	}
	cookie.Description = cookie.DisplayName
	cookie.Favicon = application.Favicon
	if cookie.Favicon == "" {
		cookie.Favicon = kumiBrandFavicon
	}
}
