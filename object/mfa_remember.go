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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

const MfaRememberCookieName = "casdoor_mfa_remember"

func getMfaRememberSignature(userId string, deadline string) (string, error) {
	cert, err := getCert("admin", "cert-built-in")
	if err != nil {
		return "", err
	}
	if cert == nil {
		return "", fmt.Errorf("the cert: admin/cert-built-in is not found")
	}

	seed := cert.PrivateKey
	if cert.IsHsmKey() {
		seed, err = getHsmSecret(cert, "mfa-remember")
		if err != nil {
			return "", err
		}
	}
	if seed == "" {
		return "", fmt.Errorf("the cert: admin/cert-built-in is not found")
	}

	key := sha256.Sum256([]byte("mfa-remember:" + seed))
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(userId + "|" + deadline))
	return hex.EncodeToString(mac.Sum(nil)), nil
}
