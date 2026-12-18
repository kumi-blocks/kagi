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
	"github.com/kumi-blocks/kagi/util"
)

const PermissionResourceTypeMcpTool = "MCP tool"

// PermissionCondition limits an "MCP tool" permission to the calls whose argument passes it, e.g. the "factory" argument
// must be one of the user's groups. The value is a comma-separated list that may refer to the calling user, such as
// ${user.name}, ${user.owner}, ${user.groups}, ${user.groupNames}, ${user.affiliation} and ${user.properties.<key>}.
type PermissionCondition struct {
	Argument string `json:"argument"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
}

// McpCaller is who calls a tool through the MCP gateway: the user, the OAuth client and the agent acting for the user
type McpCaller struct {
	User        string
	Application string
	ClientId    string
	Agent       *Agent
	Actor       *ActClaim
	AuthMethod  string
	TokenId     string
}

// getUserGroupsWithAncestors returns the user's groups and the groups above them, so that a permission of a department
// covers the teams in it
func getUserGroupsWithAncestors(user *User) []string {
	res := []string{}
	if len(user.Groups) == 0 {
		return res
	}

	parents := map[string]string{}
	groups, err := GetGroups(user.Owner)
	if err == nil {
		for _, group := range groups {
			parents[group.GetId()] = util.GetId(group.Owner, group.ParentId)
		}
	}

	seen := map[string]bool{}
	for _, groupId := range user.Groups {
		for groupId != "" && !seen[groupId] {
			seen[groupId] = true
			res = append(res, groupId)
			parent, ok := parents[groupId]
			if !ok {
				break
			}
			groupId = parent
		}
	}
	return res
}
