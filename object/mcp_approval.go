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

const (
	McpApprovalPending  = "Pending"
	McpApprovalApproved = "Approved"
	McpApprovalRejected = "Rejected"
	McpApprovalUsed     = "Used"
)

// McpApproval is a call of a tool that needs a person's approval: the agent's call is held, an admin of the
// organization approves or rejects it, and the same call (user, agent, tool and arguments) then goes through once
type McpApproval struct {
	Owner       string `xorm:"varchar(100) notnull pk" json:"owner"`
	Name        string `xorm:"varchar(100) notnull pk" json:"name"`
	CreatedTime string `xorm:"varchar(100)" json:"createdTime"`

	Server        string `xorm:"varchar(100) index" json:"server"`
	Tool          string `xorm:"varchar(200)" json:"tool"`
	User          string `xorm:"varchar(200)" json:"user"`
	Agent         string `xorm:"varchar(200)" json:"agent"`
	Application   string `xorm:"varchar(100)" json:"application"`
	Arguments     string `xorm:"mediumtext" json:"arguments"`
	ArgumentsHash string `xorm:"varchar(100) index" json:"argumentsHash"`
	TraceId       string `xorm:"varchar(100)" json:"traceId"`
	ClientIp      string `xorm:"varchar(100)" json:"clientIp"`

	State       string `xorm:"varchar(100) index" json:"state"`
	Approver    string `xorm:"varchar(200)" json:"approver"`
	ApproveTime string `xorm:"varchar(100)" json:"approveTime"`
	Comment     string `xorm:"varchar(1000)" json:"comment"`
	ExpireTime  string `xorm:"varchar(100)" json:"expireTime"`
	UsedTime    string `xorm:"varchar(100)" json:"usedTime"`
	UsedTraceId string `xorm:"varchar(100)" json:"usedTraceId"`
}

func (approval *McpApproval) GetId() string {
	return util.GetId(approval.Owner, approval.Name)
}
