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
	"fmt"
	"unicode/utf8"

	"github.com/kumi-blocks/kagi/kumi"
)

// checkKumiPasswordPolicy applies the tenant's minimum length (ADR 14 §4), which the upstream options cannot say.
func checkKumiPasswordPolicy(organization *Organization, password string) string {
	if organization == nil {
		return ""
	}
	if n := kumi.ReadMinLength(organization.PasswordOptions); utf8.RuneCountInString(password) < n {
		return fmt.Sprintf("The password must have at least %d characters", n)
	}
	return ""
}
