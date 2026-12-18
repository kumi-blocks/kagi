// Copyright 2021 The Casdoor Authors. All Rights Reserved.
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

// Package routers
// @APIVersion 1.503.0
// @Title Casdoor RESTful API
// @Description Swagger Docs of Casdoor Backend API
// @Contact casbin@googlegroups.com
// @SecurityDefinition AccessToken apiKey Authorization header
// @Schemes https,http
// @ExternalDocs Find out more about Casdoor
// @ExternalDocsUrl https://casdoor.org/
package routers

import (
	"github.com/beego/beego/v2/server/web"
	"github.com/kumi-blocks/kagi/controllers"
)

// InitAPI registers only Kagi's public surface (routers/kumi.go) of the engine: the OAuth and OIDC protocol. The
// console signs people in through /v1 (ADR 30), so the engine serves no login page.
func InitAPI() {
	web.Router("/api/login/oauth/access_token", &controllers.ApiController{}, "POST:GetOAuthToken")
	web.Router("/api/login/oauth/refresh_token", &controllers.ApiController{}, "POST:RefreshToken")
	web.Router("/api/login/oauth/introspect", &controllers.ApiController{}, "POST:IntrospectToken")
	web.Router("/api/login/oauth/revoke", &controllers.ApiController{}, "POST:RevokeToken")
	web.Router("/api/userinfo", &controllers.ApiController{}, "GET,POST:GetUserinfo")
	web.Router("/api/user", &controllers.ApiController{}, "GET:GetUserinfo2")

	web.Router("/.well-known/openid-configuration", &controllers.RootController{}, "GET:GetOidcDiscovery")
	web.Router("/.well-known/oauth-authorization-server", &controllers.RootController{}, "GET:GetOAuthServerMetadata")
	web.Router("/.well-known/jwks", &controllers.RootController{}, "*:GetJwks")
	web.Router("/.well-known/access-token-jwks", &controllers.RootController{}, "GET:GetAccessTokenJwks")
}
