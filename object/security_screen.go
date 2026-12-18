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

type SecurityHour struct {
	Hour    string `json:"hour"`
	Success int    `json:"success"`
	Failure int    `json:"failure"`
}

type SecurityRegion struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Count   int    `json:"count"`
	Failure int    `json:"failure"`
}

type SecurityEvent struct {
	Time   string `json:"time"`
	Kind   string `json:"kind"`
	User   string `json:"user"`
	Ip     string `json:"ip"`
	Detail string `json:"detail"`
}

type SecurityAlert struct {
	Kind   string `json:"kind"`
	Level  string `json:"level"`
	Count  int    `json:"count"`
	Detail string `json:"detail"`
}

// SecurityScreen is what the security situation screen of an organization shows: today's numbers, the last 24 hours
// and 30 days, where the sign-ins come from, the latest events and what needs attention
type SecurityScreen struct {
	Organization  string `json:"organization"`
	DisplayName   string `json:"displayName"`
	GeneratedTime string `json:"generatedTime"`

	SigninSuccessToday int     `json:"signinSuccessToday"`
	SigninFailureToday int     `json:"signinFailureToday"`
	FailureRateToday   float64 `json:"failureRateToday"`
	BlockedToday       int     `json:"blockedToday"`
	ActiveUsersToday   int     `json:"activeUsersToday"`
	ActiveUsers7Days   int     `json:"activeUsers7Days"`
	ActiveSessions     int     `json:"activeSessions"`
	Users              int64   `json:"users"`
	MfaUsers           int64   `json:"mfaUsers"`
	McpBlockedToday    int     `json:"mcpBlockedToday"`
	Truncated          bool    `json:"truncated"`

	Hours []*SecurityHour `json:"hours"`
	Days  []*SecurityDay  `json:"days"`

	IpDbLoaded bool              `json:"ipDbLoaded"`
	Provinces  []*SecurityRegion `json:"provinces"`
	Cities     []*SecurityRegion `json:"cities"`

	TopFailedIps    []*SecurityCount `json:"topFailedIps"`
	TopFailedUsers  []*SecurityCount `json:"topFailedUsers"`
	TopApplications []*SecurityCount `json:"topApplications"`

	Events []*SecurityEvent `json:"events"`
	Alerts []*SecurityAlert `json:"alerts"`

	Security *DashboardSecurity `json:"security"`
}
