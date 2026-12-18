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
	"reflect"
	"strings"

	"github.com/kumi-blocks/kagi/i18n"
)

// userProviderFields are the columns from GitHub to Custom10 that hold the ids of linked third-party accounts
var userProviderFields = getUserProviderFields()

func getUserProviderFields() []string {
	t := reflect.TypeOf(User{})
	fields := []string{}
	inside := false
	for i := 0; i < t.NumField(); i++ {
		name := t.Field(i).Name
		if name == "GitHub" {
			inside = true
		}
		if inside && t.Field(i).Type.Kind() == reflect.String {
			fields = append(fields, name)
		}
		if name == "Custom10" {
			break
		}
	}
	return append(fields, "Ldap")
}

func getUserStringField(user *User, field string) string {
	return reflect.ValueOf(user).Elem().FieldByName(field).String()
}

// GetUserMergeError tells why the account "from" can't be merged into the account "into",
// an empty string means that "into" can take over everything "from" signs in with
func GetUserMergeError(from *User, into *User, lang string) string {
	if from == nil || into == nil || from.Owner != into.Owner || from.Name == into.Name {
		return i18n.Translate(lang, "auth:Unauthorized operation")
	}
	if from.IsAdminUser() || into.IsAdminUser() || from.IsDeleted || into.IsDeleted || from.IsForbidden || into.IsForbidden {
		return i18n.Translate(lang, "auth:Unauthorized operation")
	}
	if from.BalanceCredit != 0 || (from.Balance != 0 && getUserBalanceCurrency(from) != getUserBalanceCurrency(into)) {
		return i18n.Translate(lang, "auth:Unauthorized operation")
	}

	if from.Email != "" && into.Email != "" && !strings.EqualFold(from.Email, into.Email) {
		return i18n.Translate(lang, "check:Email already exists")
	}
	if from.Phone != "" && into.Phone != "" && (from.Phone != into.Phone || from.GetCountryCode("") != into.GetCountryCode("")) {
		return i18n.Translate(lang, "check:Phone already exists")
	}
	for _, field := range userProviderFields {
		fromValue := getUserStringField(from, field)
		intoValue := getUserStringField(into, field)
		if fromValue != "" && intoValue != "" && fromValue != intoValue {
			return fmt.Sprintf(i18n.Translate(lang, "check:The account has already linked another %s account"), field)
		}
	}

	fromLinks, err := GetThirdPartyLinksByUser(from.Owner, from.Name)
	if err != nil {
		return err.Error()
	}
	for _, link := range fromLinks {
		intoLink, err := GetThirdPartyLink(into.Owner, into.Name, link.ProviderName)
		if err != nil {
			return err.Error()
		}
		if intoLink != nil && intoLink.ProviderId != link.ProviderId {
			return fmt.Sprintf(i18n.Translate(lang, "check:The account has already linked another %s account"), link.ProviderName)
		}
	}

	return ""
}

func getUserBalanceCurrency(user *User) string {
	if user.BalanceCurrency != "" {
		return user.BalanceCurrency
	}
	organization, err := getOrganization("admin", user.Owner)
	if err == nil && organization != nil && organization.BalanceCurrency != "" {
		return organization.BalanceCurrency
	}
	return "USD"
}

// OAuthCodeRequest is what an authorization code was requested with
type OAuthCodeRequest struct {
	Application  *Application
	Provider     string
	SigninMethod string
	Scope        string
	Nonce        string
	Challenge    string
	Resource     string
}
