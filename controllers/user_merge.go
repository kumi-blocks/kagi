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

package controllers

import (
	"fmt"
	"strings"
	"time"

	"github.com/kumi-blocks/kagi/object"
	"github.com/kumi-blocks/kagi/util"
)

const pendingUserMergeSession = "pendingUserMerge"

// pendingUserMerge is the account that a provider being linked already belongs to, the
// provider sign-in proved it, so the merge only has to be confirmed within a few minutes
type pendingUserMerge struct {
	UserId   string `json:"userId"`
	Provider string `json:"provider"`
	Expire   int64  `json:"expire"`
}

func (c *ApiController) setPendingUserMerge(user *object.User, provider string) {
	pending := pendingUserMerge{UserId: user.GetId(), Provider: provider, Expire: time.Now().Add(10 * time.Minute).Unix()}
	c.SetSession(pendingUserMergeSession, util.StructToJson(pending))
}

// getUserByDest returns the account other than the signed-in one that owns the email or phone
func getUserByDest(user *object.User, destType string, dest string, countryCode string) (*object.User, string, error) {
	switch destType {
	case object.VerifyTypeEmail:
		other, err := object.GetUserByField(user.Owner, "email", strings.ToLower(dest))
		return other, dest, err
	case object.VerifyTypePhone:
		phone, normalizedCountryCode, ok := util.GetNormalizedPhone(dest, user.GetCountryCode(countryCode))
		if !ok {
			return nil, "", nil
		}
		other, err := object.GetUserByPhoneAndCountryCode(user.Owner, phone, normalizedCountryCode)
		if err != nil {
			return nil, "", err
		}
		checkDest, _ := util.GetE164Number(phone, normalizedCountryCode)
		return other, checkDest, nil
	}
	return nil, "", fmt.Errorf("unknown type: %s", destType)
}

// isUserDestMergeable tells whether the code for a new email or phone may be sent: the address
// is free, or the account that owns it can be merged with the signed-in one either way
func isUserDestMergeable(user *object.User, destType string, dest string, countryCode string) bool {
	if user == nil {
		return true
	}

	other, _, err := getUserByDest(user, destType, dest, countryCode)
	if err != nil || other == nil || other.Name == user.Name {
		return err == nil
	}
	return object.GetUserMergeError(user, other, "en") == "" || object.GetUserMergeError(other, user, "en") == ""
}
