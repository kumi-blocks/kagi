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
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"
)

const (
	MfaTotpPeriodInSeconds = 30
)

// errTotpUsed is of a right passcode that no longer passes: the person waits for the next one.
var errTotpUsed = errors.New("totp passcode already used")

type TotpMfa struct {
	*MfaProps
	period     uint
	secretSize uint
	digits     otp.Digits
}

func (mfa *TotpMfa) Initiate(userId string, issuer string) (*MfaProps, error) {
	// Use the provided issuer (application display name), or fall back to "Casdoor" if not provided
	if issuer == "" {
		issuer = "Casdoor"
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: userId,
		Period:      mfa.period,
		SecretSize:  mfa.secretSize,
		Digits:      mfa.digits,
	})
	if err != nil {
		return nil, err
	}

	mfaProps := MfaProps{
		MfaType: mfa.MfaType,
		Secret:  key.Secret(),
		URL:     key.URL(),
	}
	return &mfaProps, nil
}

func (mfa *TotpMfa) Enable(user *User) error {
	columns := []string{"recovery_codes", "preferred_mfa_type", "totp_secret"}

	user.RecoveryCodes = append(user.RecoveryCodes, mfa.RecoveryCodes...)
	user.TotpSecret = mfa.Secret
	if user.PreferredMfaType == "" {
		user.PreferredMfaType = mfa.MfaType
	}

	_, err := updateUser(user.GetId(), user, columns)
	if err != nil {
		return err
	}

	return nil
}

// Verify accepts each passcode once (RFC 6238 section 5.2), also the one that enrols the secret: the time step must be
// later than the last one the user used. One conditional statement checks and records it, so that of parallel requests
// with the same passcode, in any replica, only one passes.
func (mfa *TotpMfa) Verify(user *User, passcode string, lang string) error {
	if mfa.Secret == "" {
		return errors.New("totp is not enabled")
	}
	usedAt, err := mfa.findTimeStep(passcode, time.Now())
	if err != nil {
		return err
	}
	result, err := ormer.Engine.Exec(`UPDATE "user" SET totp_used_at = ? WHERE owner = ? AND name = ? AND COALESCE(totp_used_at, 0) < ?`,
		usedAt, user.Owner, user.Name, usedAt)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return errTotpUsed
	}
	return nil
}

// findTimeStep answers the start, in Unix seconds, of the time step of the passcode: the one of now, the next or the
// previous. The start, and not the number of the step, compares between secrets of different periods.
func (mfa *TotpMfa) findTimeStep(passcode string, now time.Time) (int64, error) {
	// an imported hardware token may have another time step or length, kept after its secret, see otp_token.go
	secret, period, digits := parseTotpSecret(mfa.Secret)
	seconds := int64(period)
	current := now.Unix() / seconds
	for _, step := range []int64{current, current + 1, current - 1} {
		matches, err := hotp.ValidateCustom(passcode, uint64(step), secret, hotp.ValidateOpts{Digits: digits, Algorithm: otp.AlgorithmSHA1})
		if err != nil {
			return 0, err
		}
		if matches {
			return step * seconds, nil
		}
	}
	return 0, errors.New("totp passcode error")
}

func NewTotpMfaUtil(config *MfaProps) *TotpMfa {
	if config == nil {
		config = &MfaProps{
			MfaType: TotpType,
		}
	}

	return &TotpMfa{
		MfaProps:   config,
		period:     MfaTotpPeriodInSeconds,
		secretSize: 20,
		digits:     otp.DigitsSix,
	}
}
