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

package routers

import (
	"fmt"
	"strings"

	"github.com/beego/beego/v2/server/web/context"
	"github.com/kumi-blocks/kagi/object"
	"github.com/kumi-blocks/kagi/util"
)

// AutoSigninFilter signs in the subject of the request's Authorization header, for that request only. Kagi's surface
// has no login page (ADR 30), so no other credential signs anyone in: neither one in the URL or in a form, nor the
// cookie of a session.
func AutoSigninFilter(ctx *context.Context) {
	startRequestSession(ctx)

	urlPath := ctx.Request.URL.Path
	if strings.HasPrefix(urlPath, "/api/login/oauth/access_token") {
		return
	}
	accessToken := parseBearerToken(ctx)
	if accessToken != "" {
		token, err := object.GetTokenByAccessToken(accessToken)
		if err != nil {
			responseError(ctx, err.Error())
			return
		}

		if token == nil {
			responseInvalidToken(ctx, nil, "invalid_token", "Access token doesn't exist in database")
			return
		}

		isExpired, expireTime := util.IsTokenExpired(token.CreatedTime, token.ExpiresIn)
		if isExpired {
			responseInvalidToken(ctx, token, "invalid_token", fmt.Sprintf("Access token has expired, expireTime = %s", expireTime))
			return
		}

		// The token's user may have been forbidden or deleted after the token was issued
		isUserActive, err := token.IsUserActive()
		if err != nil {
			responseError(ctx, err.Error())
			return
		}
		if !isUserActive {
			responseInvalidToken(ctx, token, "invalid_token", "The user is forbidden to sign in, please contact the administrator")
			return
		}

		// Validate DPoP proof for DPoP-bound tokens (RFC 9449).
		if token.TokenType == "DPoP" {
			dpopProof := ctx.Request.Header.Get("DPoP")
			if dpopProof == "" {
				responseInvalidToken(ctx, token, "invalid_dpop_proof", "DPoP proof header required for DPoP-bound access token")
				return
			}
			htu := object.GetDPoPHtu(ctx.Request.Host, ctx.Request.URL.Path)
			jkt, dpopErr := object.ValidateDPoPProof(dpopProof, ctx.Request.Method, htu, accessToken)
			if dpopErr != nil {
				responseInvalidToken(ctx, token, "invalid_dpop_proof", fmt.Sprintf("DPoP proof validation failed: %s", dpopErr.Error()))
				return
			}
			if jkt != token.DPoPJkt {
				responseInvalidToken(ctx, token, "invalid_token", "DPoP proof key binding mismatch")
				return
			}
		}

		application, err := object.GetApplicationByUserId(fmt.Sprintf("app/%s", token.Application))
		if err != nil {
			responseError(ctx, err.Error())
			return
		}
		if application == nil {
			responseError(ctx, fmt.Sprintf("No application is found for userId: app/%s", token.Application))
			return
		}

		var userId string
		if token.GrantType == "client_credentials" {
			userId = object.GetAppUserId(application)
		} else {
			userId = util.GetId(token.Organization, token.User)
		}
		setSessionUser(ctx, userId)
		setSessionOidc(ctx, token.Scope, application.ClientId)
		return
	}

	userId, err := getUsernameByBasicAuth(ctx)
	if err != nil {
		responseError(ctx, err.Error())
		return
	}
	if userId != "" {
		setSessionUser(ctx, userId)
	}
}
