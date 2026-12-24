// Copyright 2025 The Casdoor Authors. All Rights Reserved.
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
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func TestTotpMfaInitiate_WithCustomIssuer(t *testing.T) {
	totpMfa := NewTotpMfaUtil(nil)
	// Test with custom issuer (application display name)
	customIssuer := "My Application"
	mfaProps, err := totpMfa.Initiate("test/user", customIssuer)
	if err != nil {
		t.Errorf("Initiate failed: %v", err)
	}

	if mfaProps == nil {
		t.Error("Initiate returned nil mfaProps")
		return
	}

	if mfaProps.MfaType != TotpType {
		t.Errorf("Expected MFA type %s, got %s", TotpType, mfaProps.MfaType)
	}

	if mfaProps.Secret == "" {
		t.Error("Secret should not be empty")
	}

	if mfaProps.URL == "" {
		t.Error("URL should not be empty")
	}

	// Verify the URL contains the custom issuer (URL-encoded or plain)
	if !strings.Contains(mfaProps.URL, customIssuer) && !strings.Contains(mfaProps.URL, "My%20Application") {
		t.Errorf("URL should contain custom issuer '%s', got: %s", customIssuer, mfaProps.URL)
	}

	// Verify the URL contains the user ID
	if !strings.Contains(mfaProps.URL, "test/user") {
		t.Errorf("URL should contain user ID 'test/user', got: %s", mfaProps.URL)
	}
}

func TestTotpFindTimeStep(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	now := time.Unix(1_800_000_015, 0)
	cases := []struct {
		name   string
		stored string
		period int64
		digits otp.Digits
		offset int64
		found  bool
	}{
		{"now", secret, 30, otp.DigitsSix, 0, true},
		{"previous step", secret, 30, otp.DigitsSix, -1, true},
		{"next step", secret, 30, otp.DigitsSix, 1, true},
		{"two steps ago", secret, 30, otp.DigitsSix, -2, false},
		{"imported token", secret + "?period=60&digits=8", 60, otp.DigitsEight, -1, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			startsAt := (now.Unix()/c.period + c.offset) * c.period
			passcode, err := totp.GenerateCodeCustom(secret, time.Unix(startsAt, 0), totp.ValidateOpts{Period: uint(c.period), Digits: c.digits})
			if err != nil {
				t.Fatal(err)
			}
			got, err := NewTotpMfaUtil(&MfaProps{MfaType: TotpType, Secret: c.stored}).findTimeStep(passcode, now)
			if (err == nil) != c.found || (c.found && got != startsAt) {
				t.Fatalf("time step = %d, %v, want %d, found %v", got, err, startsAt, c.found)
			}
		})
	}
}
