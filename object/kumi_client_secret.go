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
	"crypto/subtle"
	"time"

	"github.com/xorm-io/core"

	"github.com/kumi-blocks/kagi/util"
)

const (
	clientSecretColumn             = "client_secret"
	previousClientSecretColumn     = "previous_client_secret"
	previousSecretExpireTimeColumn = "previous_secret_expire_time"
)

// IsClientSecret says the secret is the one of the application, or the one it replaced while their overlap lasts.
func (application *Application) IsClientSecret(secret string) bool {
	if isSameSecret(application.ClientSecret, secret) {
		return true
	}
	return !application.ReadPreviousSecretExpiry().IsZero() && isSameSecret(application.PreviousClientSecret, secret)
}

// ReadPreviousSecretExpiry is zero when the application has no other secret that still works.
func (application *Application) ReadPreviousSecretExpiry() time.Time {
	expiry := time.Unix(application.PreviousSecretExpireTime, 0).UTC()
	if application.PreviousClientSecret == "" || !time.Now().Before(expiry) {
		return time.Time{}
	}
	return expiry
}

func isSameSecret(want, got string) bool {
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// RotateApplicationSecret puts secret in the place of the current one, which still works until previousUntil; a zero time
// ends it at once. A secret from an earlier rotation ends in any case. The row lock keeps two rotations at the same time
// from answering a secret that never works.
func RotateApplicationSecret(id, secret string, previousUntil time.Time) (bool, error) {
	return changeApplicationSecrets(id, func(application *Application) {
		application.PreviousClientSecret, application.PreviousSecretExpireTime = "", 0
		if !previousUntil.IsZero() {
			application.PreviousClientSecret, application.PreviousSecretExpireTime = application.ClientSecret, previousUntil.Unix()
		}
		application.ClientSecret = secret
	})
}

func EndPreviousApplicationSecret(id string) (bool, error) {
	return changeApplicationSecrets(id, func(application *Application) {
		application.PreviousClientSecret, application.PreviousSecretExpireTime = "", 0
	})
}

func changeApplicationSecrets(id string, change func(application *Application)) (bool, error) {
	owner, name, err := util.GetOwnerAndNameFromIdWithError(id)
	if err != nil {
		return false, err
	}
	session := ormer.Engine.NewSession()
	defer session.Close()
	if err = session.Begin(); err != nil {
		return false, err
	}
	application := Application{}
	existed, err := session.ID(core.PK{owner, name}).ForUpdate().Get(&application)
	if err != nil || !existed {
		return false, err
	}
	change(&application)
	_, err = session.ID(core.PK{owner, name}).Cols(clientSecretColumn, previousClientSecretColumn, previousSecretExpireTimeColumn).Update(&application)
	if err != nil {
		return false, err
	}
	return true, session.Commit()
}
