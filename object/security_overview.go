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

type SecurityCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type SecurityDay struct {
	Date    string `json:"date"`
	Success int    `json:"success"`
	Failure int    `json:"failure"`
	Signups int    `json:"signups"`
}

// SecurityOverview sums up the sign-ins, failures, admin operations and new places and devices of an organization
// over a period, for the security dashboard and the monthly report
type SecurityOverview struct {
	Organization string `json:"organization"`
	From         string `json:"from"`
	To           string `json:"to"`

	Requests        int     `json:"requests"`
	SigninSuccess   int     `json:"signinSuccess"`
	SigninFailure   int     `json:"signinFailure"`
	FailureRate     float64 `json:"failureRate"`
	Signups         int     `json:"signups"`
	AdminOperations int     `json:"adminOperations"`
	Denied          int     `json:"denied"`
	ActiveUsers     int     `json:"activeUsers"`
	NewLocations    int     `json:"newLocations"`
	NewDevices      int     `json:"newDevices"`
	Truncated       bool    `json:"truncated"`

	Days              []*SecurityDay   `json:"days"`
	TopFailedIps      []*SecurityCount `json:"topFailedIps"`
	TopFailedUsers    []*SecurityCount `json:"topFailedUsers"`
	TopActions        []*SecurityCount `json:"topActions"`
	TopAdmins         []*SecurityCount `json:"topAdmins"`
	RecentSigninRisks []*SigninTrace   `json:"recentSigninRisks"`

	// the tool calls of AI agents through the MCP gateway
	McpCalls           int              `json:"mcpCalls"`
	McpBlocked         int              `json:"mcpBlocked"`
	McpPendingApproval int              `json:"mcpPendingApproval"`
	McpAgents          int              `json:"mcpAgents"`
	TopMcpTools        []*SecurityCount `json:"topMcpTools"`
	TopMcpAgents       []*SecurityCount `json:"topMcpAgents"`
	TopMcpBlockedTools []*SecurityCount `json:"topMcpBlockedTools"`
}
