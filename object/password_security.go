// Copyright 2026 The Casdoor Authors. All Rights Reserved.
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

package object

import (
	"fmt"

	"github.com/beego/beego/v2/core/logs"
	"github.com/kumi-blocks/kagi/action"
	"github.com/kumi-blocks/kagi/i18n"
)

// runPasswordChecks runs the organization's password check actions, returning the reason of the first that refuses
func runPasswordChecks(owner string, policy *SecurityPolicy, password string, username string, isSignin bool) string {
	for _, name := range policy.PasswordCheckPlugins {
		m, _, err := getInstalledAction(owner, name, "password-check")
		if err != nil {
			logs.Warn("the password check: %s is skipped: %s", name, err.Error())
			continue
		}
		resp, err := action.CheckPassword(m, &action.Config{}, password, username, isSignin)
		if err != nil {
			logs.Warn("the password check: %s is skipped: %s", name, err.Error())
			continue
		}
		if !resp.Ok {
			return resp.Reason
		}
	}
	return ""
}

// checkPasswordSecurityPolicy refuses the passwords that a check action of the organization refuses
func checkPasswordSecurityPolicy(organization *Organization, password string, username string, lang string) string {
	policy := GetSecurityPolicy(organization)
	if policy == nil || password == "" || len(policy.PasswordCheckPlugins) == 0 {
		return ""
	}

	reason := runPasswordChecks(organization.Name, policy, password, username, false)
	if reason != "" {
		return fmt.Sprintf(i18n.Translate(lang, "check:The password is not allowed: %s"), reason)
	}
	return ""
}

// MarkWeakPasswordOnSignin asks the user to change the password at this sign-in when a check action of the
// organization refuses it, e.g. because it has appeared in data breaches since it was set
func MarkWeakPasswordOnSignin(user *User, password string) {
	if user == nil || user.NeedUpdatePassword || password == "" {
		return
	}
	policy := GetCachedSecurityPolicy(user.Owner)
	if policy == nil || len(policy.PasswordCheckPlugins) == 0 {
		return
	}

	if runPasswordChecks(user.Owner, policy, password, user.Name, true) == "" {
		return
	}

	user.NeedUpdatePassword = true
	_, err := ormer.Engine.Where("owner = ? and name = ?", user.Owner, user.Name).Cols("need_update_password").Update(user)
	if err != nil {
		logs.Warn("the user: %s is not asked to change the password: %s", user.GetId(), err.Error())
	}
}
