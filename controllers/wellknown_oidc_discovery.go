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

package controllers

import (
	"net/http"

	"github.com/kumi-blocks/kagi/object"
)

// GetOidcDiscovery
// @Title GetOidcDiscovery
// @Tag OIDC API
// @Description Get Oidc Discovery
// @Success 200 {object} object.OidcDiscovery
// @router /.well-known/openid-configuration [get]
func (c *RootController) GetOidcDiscovery() {
	host := c.Ctx.Request.Host
	c.Data["json"] = object.GetOidcDiscovery(host, "")
	c.ServeJSON()
}

// GetJwks
// @Title GetJwks
// @Tag OIDC API
// @Success 200 {object} jose.JSONWebKey
// @router /.well-known/jwks [get]
func (c *RootController) GetJwks() {
	jwks, err := object.GetJsonWebKeySetWithSm2("")
	if err != nil {
		c.responseWellKnownError(http.StatusInternalServerError, err)
		return
	}
	c.Data["json"] = jwks
	c.ServeJSON()
}

// GetOAuthServerMetadata
// @Title GetOAuthServerMetadata
// @Tag OAuth API
// @Description Get OAuth 2.0 Authorization Server Metadata (RFC 8414)
// @Success 200 {object} object.OidcDiscovery
// @router /.well-known/oauth-authorization-server [get]
func (c *RootController) GetOAuthServerMetadata() {
	host := c.Ctx.Request.Host
	c.Data["json"] = object.GetOidcDiscovery(host, "")
	c.ServeJSON()
}

// responseWellKnownError responds with an error status instead of 200, the standard clients of these endpoints only check the status
func (c *RootController) responseWellKnownError(status int, err error) {
	c.Ctx.Output.SetStatus(status)
	c.ResponseError(err.Error())
}
