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

// InitAPI registers only Kagi's public surface (routers/kumi.go): the OAuth and OIDC protocol and the /api endpoints
// the hosted login pages call.
func InitAPI() {
	web.Router("/api/get-account", &controllers.ApiController{}, "GET:GetAccount")
	web.Router("/api/get-app-login", &controllers.ApiController{}, "GET:GetApplicationLogin")
	web.Router("/api/get-application", &controllers.ApiController{}, "GET:GetApplication")
	web.Router("/api/get-default-application", &controllers.ApiController{}, "GET:GetDefaultApplication")
	web.Router("/api/login", &controllers.ApiController{}, "POST:Login")
	web.Router("/api/logout", &controllers.ApiController{}, "GET,POST:Logout")
	web.Router("/api/callback", &controllers.ApiController{}, "POST:Callback")
	web.Router("/api/set-password", &controllers.ApiController{}, "POST:SetPassword")
	web.Router("/api/get-captcha-status", &controllers.ApiController{}, "GET:GetCaptchaStatus")
	web.Router("/api/get-captcha", &controllers.ApiController{}, "GET:GetCaptcha")
	web.Router("/api/verify-captcha", &controllers.ApiController{}, "POST:VerifyCaptcha")
	web.Router("/api/send-verification-code", &controllers.ApiController{}, "POST:SendVerificationCode")
	web.Router("/api/verify-code", &controllers.ApiController{}, "POST:VerifyCode")
	web.Router("/api/webauthn/signin/begin", &controllers.ApiController{}, "GET:WebAuthnSigninBegin")
	web.Router("/api/webauthn/signin/finish", &controllers.ApiController{}, "POST:WebAuthnSigninFinish")
	web.Router("/api/mfa/setup/initiate", &controllers.ApiController{}, "POST:MfaSetupInitiate")
	web.Router("/api/mfa/setup/verify", &controllers.ApiController{}, "POST:MfaSetupVerify")
	web.Router("/api/mfa/setup/enable", &controllers.ApiController{}, "POST:MfaSetupEnable")
	web.Router("/api/check-user-password", &controllers.ApiController{}, "POST:CheckUserPassword")
	web.Router("/api/get-user-application", &controllers.ApiController{}, "GET:GetUserApplication")
	web.Router("/api/get-email-and-phone", &controllers.ApiController{}, "GET:GetEmailAndPhone")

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
