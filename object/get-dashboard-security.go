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

// DashboardSecurity is what the dashboard checks the security of an organization (or of all of them) against.
type DashboardSecurity struct {
	Users         int64 `json:"users"`
	InactiveUsers int64 `json:"inactiveUsers"`
	InactiveDays  int   `json:"inactiveDays"`

	Admins           int64 `json:"admins"`
	AdminsWithoutMfa int64 `json:"adminsWithoutMfa"`

	Organizations int `json:"organizations"`
	// how many organizations turn each protection of the security policy on
	Policies map[string]int `json:"policies"`

	Applications                   int `json:"applications"`
	ApplicationsWithSessionControl int `json:"applicationsWithSessionControl"`

	Certs             int `json:"certs"`
	CertsExpiring     int `json:"certsExpiring"`
	CertsRotated      int `json:"certsRotated"`
	CertAlertDays     int `json:"certAlertDays"`
	NearestCertExpiry int `json:"nearestCertExpiry"`

	SigninDates   []string `json:"signinDates"`
	Signins       []int    `json:"signins"`
	FailedSignins []int    `json:"failedSignins"`

	RecentDays          int   `json:"recentDays"`
	NewLocationSignins  int64 `json:"newLocationSignins"`
	NewDeviceSignins    int64 `json:"newDeviceSignins"`
	McpCalls            int64 `json:"mcpCalls"`
	McpBlockedCalls     int64 `json:"mcpBlockedCalls"`
	PasswordCheckedOrgs int   `json:"passwordCheckedOrgs"`
}
