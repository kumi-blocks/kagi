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
	"os"
	"strings"

	"github.com/beego/beego/v2/server/web"
	"github.com/beego/beego/v2/server/web/context"

	"github.com/google/uuid"
	"github.com/kumi-blocks/kagi/object"
)

// Kagi exposes one API (ADR 06): its own /v1, the OAuth and OIDC protocol, and the login pages with the few /api
// endpoints they call. Everything else of the identity provider, its administration included, answers 404 to
// everyone, with or without a session.
var (
	kumiProtocolPaths = []string{
		"/api/login/oauth/access_token", "/api/login/oauth/refresh_token", "/api/login/oauth/introspect", "/api/login/oauth/revoke",
		"/api/userinfo", "/api/user",
		"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server", "/.well-known/jwks", "/.well-known/access-token-jwks",
	}
	kumiLoginAPIPaths = []string{
		"/api/get-account", "/api/get-app-login", "/api/get-application", "/api/get-default-application",
		"/api/login", "/api/logout", "/api/callback", "/api/set-password",
		"/api/get-captcha-status", "/api/get-captcha", "/api/verify-captcha", "/api/send-verification-code", "/api/verify-code",
		"/api/webauthn/signin/begin", "/api/webauthn/signin/finish",
		"/api/mfa/setup/initiate", "/api/mfa/setup/verify", "/api/mfa/setup/enable", "/api/check-user-password", "/api/get-user-application",
	}
	kumiLoginPages      = []string{"/", "/login/oauth/authorize", "/callback", "/captcha", "/mfa/setup", "/update-password", "/forget"}
	kumiLoginPagePrefix = []string{"/login/", "/update-password/", "/forget/", "/assets/"}
	kumiStaticFiles     = []string{"/favicon.ico", "/favicon.svg", "/manifest.webmanifest", "/robots.txt"}
)

const (
	kumiAPIPrefix          = "/v1/"
	kumiRecoveryLookupPath = "/api/get-email-and-phone"
	kumiLoginPath          = "/login"
	builtInOrganization    = "built-in"
	builtInApplication     = "app-built-in"
	kumiBrandName          = "Kumi"
	kumiBrandFavicon       = "/favicon.svg"
)

// kumiPlatformTenant is the tenant whose login page answers /login (ADR 19). Kagi refuses to start without it.
var kumiPlatformTenant = readKumiPlatformTenant()

func readKumiPlatformTenant() string {
	id, err := uuid.Parse(os.Getenv("TENANCY_TENANT_ID"))
	if err != nil {
		return ""
	}
	return id.String()
}

func isKumiProtocolPath(urlPath string) bool {
	for _, path := range kumiProtocolPaths {
		if urlPath == path {
			return true
		}
	}
	return false
}

func isKumiPublicPath(urlPath string) bool {
	if isKumiProtocolPath(urlPath) {
		return true
	}
	for _, list := range [][]string{kumiLoginAPIPaths, kumiLoginPages, kumiStaticFiles} {
		for _, path := range list {
			if urlPath == path {
				return true
			}
		}
	}
	for _, prefix := range kumiLoginPagePrefix {
		if strings.HasPrefix(urlPath, prefix) && !strings.Contains(urlPath, "..") {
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
		if urlPath == kumiLoginPath {
			redirectToKumiPlatformLogin(ctx)
			return
		}
		if namesKumiBuiltIn(ctx.Request) || (!isKumiPublicPath(urlPath) && !isKumiRecoveryLookupAllowed(ctx)) {
			http.NotFound(ctx.ResponseWriter, ctx.Request)
		}
	}
}

// redirectToKumiPlatformLogin sends /login, which names no tenant, to the login page of the platform tenant: the
// identity provider's own organization is never a way in (ADR 19)
func redirectToKumiPlatformLogin(ctx *context.Context) {
	if kumiPlatformTenant == "" {
		http.NotFound(ctx.ResponseWriter, ctx.Request)
		return
	}
	target := kumiLoginPath + "/" + kumiPlatformTenant
	if ctx.Request.URL.RawQuery != "" {
		target += "?" + ctx.Request.URL.RawQuery
	}
	http.Redirect(ctx.ResponseWriter, ctx.Request, target, http.StatusFound)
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

// isKumiRecoveryLookupAllowed lets the "forgot password" page find where to send the code only in a tenant that
// turned the password recovery on (ADR 14 §2); elsewhere it answers 404, so it tells nobody which usernames exist.
func isKumiRecoveryLookupAllowed(ctx *context.Context) bool {
	if ctx.Request.URL.Path != kumiRecoveryLookupPath {
		return false
	}
	enabled, err := object.IsKumiPasswordRecoveryEnabled(ctx.Request.URL.Query().Get("organization"))
	return err == nil && enabled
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

// refuseKumiNonSessionCredential answers 401 when a login page endpoint gets a token or a key: a Kumi access
// token never becomes a user of the identity provider
func refuseKumiNonSessionCredential(ctx *context.Context) bool {
	urlPath := ctx.Request.URL.Path
	if !strings.HasPrefix(urlPath, "/api/") || isKumiProtocolPath(urlPath) || urlPath == "/api/callback" || !hasKumiNonSessionCredential(ctx) {
		return false
	}
	ctx.Output.SetStatus(http.StatusUnauthorized)
	responseError(ctx, "the login pages accept only a session, not a token or a key")
	return true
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
