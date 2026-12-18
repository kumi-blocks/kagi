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
	"net/url"
	"strconv"
	"strings"

	"github.com/pquerna/otp"
)

// Hardware OTP tokens (such as those of Feitian and Jianshi) come with their seeds in a PSKC file (RFC 6030) or a
// CSV from the vendor. Importing binds each token to a user as the user's TOTP authenticator. A token whose time step
// or length is not the 30 seconds and 6 digits of authenticator apps keeps them after its secret:
// "SECRET?period=60&digits=8".

func parseTotpSecret(value string) (string, uint, otp.Digits) {
	secret, query, found := strings.Cut(value, "?")
	period, digits := uint(MfaTotpPeriodInSeconds), otp.DigitsSix
	if !found {
		return secret, period, digits
	}
	values, err := url.ParseQuery(query)
	if err != nil {
		return secret, period, digits
	}
	if p, err := strconv.Atoi(values.Get("period")); err == nil && p > 0 {
		period = uint(p)
	}
	if values.Get("digits") == "8" {
		digits = otp.DigitsEight
	}
	return secret, period, digits
}

type OtpToken struct {
	Serial string `json:"serial"`
	Secret string `json:"-"`
	Period int    `json:"period"`
	Digits int    `json:"digits"`
	User   string `json:"user"`
}

type OtpTokenImportResult struct {
	Imported int      `json:"imported"`
	Skipped  []string `json:"skipped"`
}
