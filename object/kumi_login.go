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

const (
	kumiConsoleSuffix      = "-console"
	kumiForgotPasswordItem = "Forgot password?"
)

// IsKumiPasswordRecoveryStored reads the sign-in items as stored, not the defaults the identity provider fills in:
// with no stored item the upstream shows "Forgot password?", while Kagi treats the recovery as off (ADR 14 §2).
func IsKumiPasswordRecoveryStored(owner string, name string) (bool, error) {
	application := Application{}
	found, err := ormer.Engine.Where("owner = ? and name = ?", owner, name).Cols("signin_items").Get(&application)
	if err != nil || !found {
		return false, err
	}
	return isKumiForgotPasswordVisible(application.SigninItems), nil
}

// IsKumiPasswordRecoveryEnabled says whether the console of the tenant's organization turned the recovery on; the
// installation's own organization never recovers through the login pages.
func IsKumiPasswordRecoveryEnabled(organization string) (bool, error) {
	if organization == "" || organization == "built-in" {
		return false, nil
	}
	return IsKumiPasswordRecoveryStored("admin", organization+kumiConsoleSuffix)
}

func isKumiForgotPasswordVisible(items []*SigninItem) bool {
	for _, item := range items {
		if item.Name == kumiForgotPasswordItem {
			return item.Visible
		}
	}
	return false
}

// SetKumiPasswordRecovery stores the application's sign-in items, the defaults included, with "Forgot password?"
// shown or hidden; the verification code endpoint of the login pages refuses the recovery when it is hidden.
func SetKumiPasswordRecovery(application *Application, enabled bool) {
	if len(application.SigninItems) == 0 {
		_ = extendApplicationWithSigninItems(application)
	}
	found := false
	for _, item := range application.SigninItems {
		if item.Name == kumiForgotPasswordItem {
			item.Visible, found = enabled, true
		}
	}
	if !found {
		application.SigninItems = append(application.SigninItems, &SigninItem{Name: kumiForgotPasswordItem, Visible: enabled, Rule: "None"})
	}
}
