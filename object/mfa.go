// Copyright 2023 The Casdoor Authors. All Rights Reserved.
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
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/kumi-blocks/kagi/i18n"
	"github.com/kumi-blocks/kagi/util"
	"github.com/xorm-io/core"
)

type MfaProps struct {
	Enabled            bool     `json:"enabled"`
	IsPreferred        bool     `json:"isPreferred"`
	MfaType            string   `json:"mfaType" form:"mfaType"`
	Secret             string   `json:"secret,omitempty"`
	CountryCode        string   `json:"countryCode,omitempty"`
	URL                string   `json:"url,omitempty"`
	RecoveryCodes      []string `json:"recoveryCodes,omitempty"`
	MfaRememberInHours int      `json:"mfaRememberInHours"`
}

type MfaInterface interface {
	Initiate(userId string, issuer string) (*MfaProps, error)
	Enable(user *User) error
	Verify(user *User, passcode string, lang string) error
}

const (
	EmailType = "email"
	SmsType   = "sms"
	TotpType  = "app"
	PushType  = "push"
)

const (
	MfaSessionUserId = "MfaSessionUserId"
	NextMfa          = "NextMfa"
	RequiredMfa      = "RequiredMfa"
)

func GetMfaUtil(mfaType string, config *MfaProps) MfaInterface {
	switch mfaType {
	case SmsType:
		return NewSmsMfaUtil(config)
	case EmailType:
		return NewEmailMfaUtil(config)
	case TotpType:
		return NewTotpMfaUtil(config)
	case PushType:
		return NewPushMfaUtil(config)
	}

	return nil
}

// VerifyMfaWithLimit counts the attempt before it checks the code and clears the count after a right one, so parallel
// attempts, in any replica, never check more codes than the limit. The count is apart from the password failures, which
// a correct password resets before every new MFA attempt.
func VerifyMfaWithLimit(user *User, verify func() error, lang string) error {
	limit, frozenMinutes, err := GetFailedSigninConfigByUser(user)
	if err != nil {
		return err
	}
	counted, err := countMfaAttempt(user, limit, time.Duration(frozenMinutes)*time.Minute)
	if err != nil {
		return err
	}
	if !counted {
		return fmt.Errorf(i18n.Translate(lang, "check:You have entered the wrong password or code too many times, please wait for %d minutes and try again"), frozenMinutes)
	}
	if err = verify(); err != nil {
		if errors.Is(err, errTotpUsed) {
			return errors.Join(err, uncountMfaAttempt(user))
		}
		return err
	}
	_, err = ormer.Engine.Exec(`UPDATE "user" SET mfa_wrong_times = 0 WHERE owner = ? AND name = ?`, user.Owner, user.Name)
	return err
}

// countMfaAttempt answers false when the user is at the limit and the freeze is not over. The columns are null for a
// user from before them.
func countMfaAttempt(user *User, limit int, frozen time.Duration) (bool, error) {
	now := time.Now()
	result, err := ormer.Engine.Exec(`UPDATE "user" SET mfa_wrong_at = ?, `+
		`mfa_wrong_times = CASE WHEN COALESCE(mfa_wrong_times, 0) >= ? THEN 1 ELSE COALESCE(mfa_wrong_times, 0) + 1 END `+
		`WHERE owner = ? AND name = ? AND (COALESCE(mfa_wrong_times, 0) < ? OR COALESCE(mfa_wrong_at, 0) <= ?)`,
		now.Unix(), limit, user.Owner, user.Name, limit, now.Add(-frozen).Unix())
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	return affected == 1, err
}

// uncountMfaAttempt gives back the attempt of a passcode already used, which is no guess. It never clears the count: a
// used passcode that someone else saw must not bring back the attempts of the wrong ones.
func uncountMfaAttempt(user *User) error {
	_, err := ormer.Engine.Exec(`UPDATE "user" SET mfa_wrong_times = mfa_wrong_times - 1 WHERE owner = ? AND name = ? AND mfa_wrong_times > 0`,
		user.Owner, user.Name)
	return err
}

// MfaRecover uses up the recovery code. It reads the codes under the lock of the user's row, so that two sign-ins never
// use the same one, nor bring back the one the other used.
func MfaRecover(user *User, recoveryCode string) error {
	session := ormer.Engine.NewSession()
	defer session.Close()
	if err := session.Begin(); err != nil {
		return err
	}
	stored := User{}
	existed, err := session.ID(core.PK{user.Owner, user.Name}).ForUpdate().Get(&stored)
	if err != nil {
		return err
	}
	i := slices.Index(stored.RecoveryCodes, recoveryCode)
	if !existed || i < 0 {
		return errors.New("recovery code not found")
	}
	stored.RecoveryCodes = slices.Delete(stored.RecoveryCodes, i, i+1)
	if _, err = session.ID(core.PK{user.Owner, user.Name}).Cols("recovery_codes").Update(&stored); err != nil {
		return err
	}
	return session.Commit()
}

func (user *User) GetMfaProps(mfaType string, masked bool) *MfaProps {
	mfaProps := &MfaProps{}

	if mfaType == SmsType {
		if !user.MfaPhoneEnabled {
			return &MfaProps{
				Enabled: false,
				MfaType: mfaType,
			}
		}

		mfaProps = &MfaProps{
			Enabled:     user.MfaPhoneEnabled,
			MfaType:     mfaType,
			CountryCode: user.CountryCode,
		}
		if masked {
			mfaProps.Secret = util.GetMaskedPhone(user.Phone)
		} else {
			mfaProps.Secret = user.Phone
		}
	} else if mfaType == EmailType {
		if !user.MfaEmailEnabled {
			return &MfaProps{
				Enabled: false,
				MfaType: mfaType,
			}
		}

		mfaProps = &MfaProps{
			Enabled: user.MfaEmailEnabled,
			MfaType: mfaType,
		}
		if masked {
			mfaProps.Secret = util.GetMaskedEmail(user.Email)
		} else {
			mfaProps.Secret = user.Email
		}
	} else if mfaType == TotpType {
		if user.TotpSecret == "" {
			return &MfaProps{
				Enabled: false,
				MfaType: mfaType,
			}
		}

		mfaProps = &MfaProps{
			Enabled: true,
			MfaType: mfaType,
		}
		if masked {
			mfaProps.Secret = ""
		} else {
			mfaProps.Secret = user.TotpSecret
		}
	} else if mfaType == PushType {
		if !user.MfaPushEnabled {
			return &MfaProps{
				Enabled: false,
				MfaType: mfaType,
			}
		}

		mfaProps = &MfaProps{
			Enabled: user.MfaPushEnabled,
			MfaType: mfaType,
		}
		if masked {
			mfaProps.Secret = util.GetMaskedEmail(user.MfaPushReceiver)
		} else {
			mfaProps.Secret = user.MfaPushReceiver
		}
		mfaProps.URL = user.MfaPushProvider
	}

	if user.PreferredMfaType == mfaType {
		mfaProps.IsPreferred = true
	}
	return mfaProps
}
