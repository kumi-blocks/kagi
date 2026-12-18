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
	"fmt"
	"time"

	"github.com/beego/beego/v2/core/logs"
	"github.com/kumi-blocks/kagi/util"
	"github.com/xorm-io/core"
)

const (
	PamStatePending   = "Pending"
	PamStateApproved  = "Approved"
	PamStateRejected  = "Rejected"
	PamStateActive    = "Active"
	PamStateExpired   = "Expired"
	PamStateReturned  = "Returned"
	PamStateCancelled = "Cancelled"
)

// PrivilegedRequest is a user's request for a privileged account or a just-in-time role. An approved account request
// becomes active when the requester first reveals the password, a role request when it is approved, and either ends
// when it's returned or expires.
type PrivilegedRequest struct {
	Owner       string `xorm:"varchar(100) notnull pk" json:"owner"`
	Name        string `xorm:"varchar(100) notnull pk" json:"name"`
	CreatedTime string `xorm:"varchar(100)" json:"createdTime"`
	UpdatedTime string `xorm:"varchar(100)" json:"updatedTime"`

	Requester          string `xorm:"varchar(100) index" json:"requester"`
	Account            string `xorm:"varchar(100) index" json:"account"`
	AccountDisplayName string `xorm:"varchar(100)" json:"accountDisplayName"`
	Type               string `xorm:"varchar(100)" json:"type"`
	Role               string `xorm:"varchar(100)" json:"role"`
	// the user was put into the role by this request, and is taken out of it when the request ends
	RoleAdded       bool   `json:"roleAdded"`
	Reason          string `xorm:"varchar(1000)" json:"reason"`
	DurationMinutes int    `json:"durationMinutes"`

	State        string `xorm:"varchar(100) index" json:"state"`
	Approver     string `xorm:"varchar(100)" json:"approver"`
	Comment      string `xorm:"varchar(1000)" json:"comment"`
	DecisionTime string `xorm:"varchar(100)" json:"decisionTime"`
	// the deadline of the current state: to be decided, to be checked out, or of the access
	ExpireTime     string `xorm:"varchar(100)" json:"expireTime"`
	StartTime      string `xorm:"varchar(100)" json:"startTime"`
	EndTime        string `xorm:"varchar(100)" json:"endTime"`
	RevealCount    int    `json:"revealCount"`
	LastRevealTime string `xorm:"varchar(100)" json:"lastRevealTime"`
}

func (request *PrivilegedRequest) GetId() string {
	return fmt.Sprintf("%s/%s", request.Owner, request.Name)
}

func formatPamTime(t time.Time) string {
	return t.Format(time.RFC3339)
}

func parsePamTime(value string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, value)
	return t, err == nil
}

// updateRequestState writes the request when it's still in the given state, so that two approvers or the job and the
// requester can't both move it
func updateRequestState(request *PrivilegedRequest, fromState string, columns ...string) (bool, error) {
	request.UpdatedTime = util.GetCurrentTime()
	columns = append(columns, "state", "updated_time")
	affected, err := ormer.Engine.ID(core.PK{request.Owner, request.Name}).Where("state = ?", fromState).Cols(columns...).Update(request)
	return affected != 0, err
}

func addPamRecord(owner string, userName string, action string, object interface{}, failure string) {
	record := &Record{
		Name:         util.GenerateId(),
		CreatedTime:  util.GetCurrentTime(),
		Organization: owner,
		User:         userName,
		Method:       "POST",
		RequestUri:   "/api/" + action,
		Action:       action,
		Object:       util.StructToJson(object),
		StatusCode:   200,
	}
	if failure != "" {
		record.StatusCode = 500
		record.Response = fmt.Sprintf("{status:\"error\", msg:\"%s\"}", failure)
		if len(failure) > 100 {
			failure = failure[:100]
		}
		record.Detail = failure
	} else {
		record.Response = "{status:\"ok\", msg:\"\"}"
	}
	util.SafeGoroutine(func() {
		AddRecord(record)
	})
}

// PamAccess is what the "Privileged access" page shows the current user
type PamAccess struct {
	Accounts  []*PamAccountView    `json:"accounts"`
	Requests  []*PrivilegedRequest `json:"requests"`
	Approvals []*PrivilegedRequest `json:"approvals"`
}

func removeUserFromPamRole(request *PrivilegedRequest) {
	role, err := getRole(request.Owner, request.Role)
	failure := ""
	if err != nil {
		failure = err.Error()
	} else if role != nil {
		userId := util.GetId(request.Owner, request.Requester)
		users := []string{}
		for _, user := range role.Users {
			if user != userId {
				users = append(users, user)
			}
		}
		role.Users = users
		_, err = ormer.Engine.ID(core.PK{role.Owner, role.Name}).Cols("users").Update(role)
		if err != nil {
			failure = err.Error()
		}
	}
	if failure != "" {
		logs.Error("failed to take the user: %s out of the role: %s of the privileged request: %s: %s", request.Requester, request.Role, request.GetId(), failure)
	}
	addPamRecord(request.Owner, request.Requester, "remove-privileged-role", map[string]string{"request": request.GetId(), "role": util.GetId(request.Owner, request.Role), "user": util.GetId(request.Owner, request.Requester)}, failure)
}

// endPrivilegedRequest returns or expires an approved or active request: the user leaves the role, and the account's
// password is due for rotation if it was revealed and the account rotates after check-in
func endPrivilegedRequest(request *PrivilegedRequest, state string) (bool, error) {
	fromState := request.State
	request.State = state
	request.EndTime = formatPamTime(time.Now())
	ok, err := updateRequestState(request, fromState, "end_time")
	if err != nil || !ok {
		return ok, err
	}

	if request.RoleAdded {
		removeUserFromPamRole(request)
	}
	if request.RevealCount > 0 {
		account, err := getPrivilegedAccount(request.Owner, request.Account)
		if err != nil {
			return true, err
		}
		if account != nil && account.RotateAfterCheckin && account.canRotate() {
			account.NeedsRotation = true
			_, err = ormer.Engine.ID(core.PK{account.Owner, account.Name}).Cols("needs_rotation").Update(account)
			if err != nil {
				return true, err
			}
		}
	}
	return true, nil
}

// ExpirePrivilegedRequests ends the requests whose deadline has passed
func ExpirePrivilegedRequests() error {
	requests := []*PrivilegedRequest{}
	err := ormer.Engine.In("state", PamStatePending, PamStateApproved, PamStateActive).Find(&requests)
	if err != nil {
		return err
	}

	now := time.Now()
	for _, request := range requests {
		expireTime, ok := parsePamTime(request.ExpireTime)
		if !ok || now.Before(expireTime) {
			continue
		}
		if request.State == PamStatePending {
			request.State = PamStateExpired
			request.EndTime = formatPamTime(now)
			ok, err = updateRequestState(request, PamStatePending, "end_time")
		} else {
			ok, err = endPrivilegedRequest(request, PamStateExpired)
		}
		if err != nil {
			logs.Error("failed to expire the privileged request: %s: %s", request.GetId(), err.Error())
			continue
		}
		if ok {
			addPamRecord(request.Owner, request.Requester, "expire-privileged-request", map[string]string{"request": request.GetId(), "account": request.Account, "role": request.Role}, "")
		}
	}
	return nil
}
