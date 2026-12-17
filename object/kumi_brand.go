// Copyright 2026 The Kumi Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package object

import "github.com/xorm-io/core"

const kumiBrandName = "Kumi"

// CloseKumiBuiltIn turns sign-in off for the identity provider's built-in organization and application. Kagi keeps
// no user there, and its admin has no password: the login pages and the token endpoint refuse both (ADR 19).
func CloseKumiBuiltIn() error {
	if _, err := ormer.Engine.ID(core.PK{"admin", "built-in"}).Cols("disable_signin").Update(&Organization{DisableSignin: true}); err != nil {
		return err
	}
	_, err := ormer.Engine.ID(core.PK{"admin", "app-built-in"}).Cols("disable_signin").Update(&Application{DisableSignin: true})
	return err
}

// ReadKumiTotpLabel names the authenticator entry after the tenant's branding, else Kumi, and the account after the
// user's email, else the username: never after the organization, whose name is the tenant id (ADR 19)
func ReadKumiTotpLabel(organization *Organization, user *User) (issuer string, account string) {
	issuer, account = kumiBrandName, user.Name
	if user.Email != "" {
		account = user.Email
	}
	if organization == nil {
		return issuer, account
	}
	console := Application{}
	found, err := ormer.Engine.Where("owner = ? and name = ?", "admin", organization.Name+kumiConsoleSuffix).Cols("title").Get(&console)
	if err == nil && found && console.Title != "" {
		issuer = console.Title
	}
	return issuer, account
}
