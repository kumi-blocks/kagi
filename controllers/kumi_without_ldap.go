//go:build kumi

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

package controllers

import "net/http"

// Kagi is built without the LDAP client (ADR 14). The router still names these handlers, so they exist and answer
// 404, as the surface filter already does before them.
func (c *ApiController) respondWithoutLdap() {
	c.Ctx.Output.SetStatus(http.StatusNotFound)
	c.ResponseError("LDAP is not part of Kagi")
}

func (c *ApiController) GetLdapUsers()  { c.respondWithoutLdap() }
func (c *ApiController) GetLdaps()      { c.respondWithoutLdap() }
func (c *ApiController) GetLdap()       { c.respondWithoutLdap() }
func (c *ApiController) AddLdap()       { c.respondWithoutLdap() }
func (c *ApiController) UpdateLdap()    { c.respondWithoutLdap() }
func (c *ApiController) DeleteLdap()    { c.respondWithoutLdap() }
func (c *ApiController) SyncLdapUsers() { c.respondWithoutLdap() }
