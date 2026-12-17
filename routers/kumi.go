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

	"github.com/beego/beego/v2/server/web"
	"github.com/beego/beego/v2/server/web/context"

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
		"/api/get-account", "/api/get-app-login", "/api/get-application", "/api/get-default-application", "/api/get-init-admin-status",
		"/api/login", "/api/logout", "/api/callback", "/api/set-password",
		"/api/get-captcha-status", "/api/get-captcha", "/api/verify-captcha", "/api/send-verification-code", "/api/verify-code",
		"/api/webauthn/signin/begin", "/api/webauthn/signin/finish",
		"/api/mfa/setup/initiate", "/api/mfa/setup/verify", "/api/mfa/setup/enable", "/api/check-user-password", "/api/get-user-application",
	}
	kumiLoginPages      = []string{"/login", "/login/oauth/authorize", "/callback", "/captcha", "/mfa/setup", "/update-password", "/result", "/forget"}
	kumiLoginPagePrefix = []string{"/login/", "/update-password/", "/result/", "/forget/", "/assets/"}
	kumiStaticFiles     = []string{"/favicon.ico", "/favicon.svg", "/manifest.webmanifest", "/robots.txt"}
)

const (
	kumiAPIPrefix          = "/v1/"
	kumiRecoveryLookupPath = "/api/get-email-and-phone"
)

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
		if !isKumiPublicPath(urlPath) && !isKumiRecoveryLookupAllowed(ctx) {
			http.NotFound(ctx.ResponseWriter, ctx.Request)
		}
	}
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
