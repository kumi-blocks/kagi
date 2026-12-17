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

import (
	"strings"

	"github.com/kumi-blocks/kagi/form"
	"github.com/kumi-blocks/kagi/kumi"
)

const (
	kumiSecondFactorKey    = "kumiSecondFactor"
	kumiAuthMethodsSession = "kumiAuthMethods"
)

// markKumiSecondFactor records that this request checked the user's second factor, which the code then states in
// the amr of the tokens (ADR 16 D4)
func (c *ApiController) markKumiSecondFactor() {
	c.Ctx.Input.SetData(kumiSecondFactorKey, true)
}

// readKumiAuthMethods answers the amr of the tokens this sign-in mints. A sign-in with credentials states only what
// it checked and keeps it in the session; a quick sign-in with the session reuses what the session's sign-in checked.
// A remembered MFA is no second factor.
func (c *ApiController) readKumiAuthMethods(userId string, authForm *form.AuthForm) []string {
	if c.Ctx.Input.Param("sessionSignin") == "true" {
		if stored, _ := c.GetSession(kumiAuthMethodsSession).(string); stored != "" {
			if owner, methods, ok := strings.Cut(stored, "|"); ok && owner == userId {
				return strings.Fields(methods)
			}
		}
		return kumi.BuildAuthMethods(authForm.Provider != "", false)
	}
	secondFactor, _ := c.Ctx.Input.GetData(kumiSecondFactorKey).(bool)
	methods := kumi.BuildAuthMethods(authForm.Provider != "", secondFactor)
	c.SetSession(kumiAuthMethodsSession, userId+"|"+strings.Join(methods, " "))
	return methods
}
