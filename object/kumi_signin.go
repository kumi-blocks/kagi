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

package object

import (
	"cmp"
	"sync"

	"github.com/kumi-blocks/kagi/cred"
	"github.com/kumi-blocks/kagi/i18n"
	"github.com/kumi-blocks/kagi/util"
)

var kumiDecoyHashes sync.Map

// answerUnknownSigninUser hides from the client whether the user exists (ADR 28): the answer is the one of a wrong
// password and the time is the one of a failed password check. The reason stays user-not-found for the sign-in
// record, and ReadPublicSigninReason hides it from the client.
func answerUnknownSigninUser(organization string, password string, lang string) error {
	spendPasswordCheck(organization, password)
	return newSigninError(SigninReasonUserNotFound, i18n.Translate(lang, "check:password or code is incorrect"))
}

// spendPasswordCheck compares the password with a decoy hash of the organization's password type, twice, as a
// wrong password of a user is compared with the organization's salt and the user's.
func spendPasswordCheck(organization string, password string) {
	passwordType, salt := "plain", ""
	if org, err := getOrganization("admin", organization); err == nil && org != nil {
		passwordType, salt = cmp.Or(org.PasswordType, passwordType), org.PasswordSalt
	}
	manager := cred.GetCredManager(passwordType)
	if manager == nil {
		return
	}
	key := passwordType + "/" + salt
	hash, ok := kumiDecoyHashes.Load(key)
	if !ok {
		hash, _ = kumiDecoyHashes.LoadOrStore(key, manager.GetHashedPassword(util.GenerateClientSecret(), salt))
	}
	manager.IsPasswordCorrect(password, hash.(string), salt)
	manager.IsPasswordCorrect(password, hash.(string), salt)
}

// ReadPublicSigninReason is the reason the client sees: an unknown user reads as a wrong password.
func ReadPublicSigninReason(reason string) string {
	if reason == SigninReasonUserNotFound {
		return SigninReasonWrongPassword
	}
	return reason
}
