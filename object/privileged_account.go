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
)

// The kinds of privileged account. "Role" is a role of the organization that users are put into for a while (just-in-time
// elevation), the others are shared admin accounts of target systems.
const (
	PamTypeLinux      = "Linux"
	PamTypeWindows    = "Windows"
	PamTypeMysql      = "MySQL"
	PamTypePostgresql = "PostgreSQL"
	PamTypeLdap       = "LDAP"
	PamTypeAd         = "Active Directory"
	PamTypeOther      = "Other"
	PamTypeRole       = "Role"
)

// PrivilegedAccount is a shared admin account of a target system kept in the vault, or a role that users can be
// elevated into for a while. The secrets are kept SM4-encrypted and are only handed out to the requester of an
// active access request.
type PrivilegedAccount struct {
	Owner       string `xorm:"varchar(100) notnull pk" json:"owner"`
	Name        string `xorm:"varchar(100) notnull pk" json:"name"`
	CreatedTime string `xorm:"varchar(100)" json:"createdTime"`
	UpdatedTime string `xorm:"varchar(100)" json:"updatedTime"`
	DisplayName string `xorm:"varchar(100)" json:"displayName"`
	Description string `xorm:"varchar(1000)" json:"description"`

	Type          string `xorm:"varchar(100)" json:"type"`
	Host          string `xorm:"varchar(200)" json:"host"`
	Port          int    `json:"port"`
	Database      string `xorm:"varchar(100)" json:"database"`
	Username      string `xorm:"varchar(200)" json:"username"`
	Secret        string `xorm:"mediumtext" json:"secret"`
	AdminUsername string `xorm:"varchar(200)" json:"adminUsername"`
	AdminSecret   string `xorm:"mediumtext" json:"adminSecret"`
	// the new password of a rotation that may or may not have reached the target system
	PendingSecret string `xorm:"mediumtext" json:"-"`
	// the SSH host key fingerprint, pinned on the first connection when empty
	HostKey       string `xorm:"varchar(200)" json:"hostKey"`
	SkipTlsVerify bool   `json:"skipTlsVerify"`
	Role          string `xorm:"varchar(100)" json:"role"`

	// the users who may request access, everyone of the organization when empty
	Users              []string `xorm:"mediumtext" json:"users"`
	Approvers          []string `xorm:"mediumtext" json:"approvers"`
	RequireApproval    bool     `json:"requireApproval"`
	MaxCheckoutMinutes int      `json:"maxCheckoutMinutes"`
	RotateAfterCheckin bool     `json:"rotateAfterCheckin"`
	RotateIntervalDays int      `json:"rotateIntervalDays"`
	PasswordLength     int      `json:"passwordLength"`
	PasswordCharset    string   `xorm:"varchar(100)" json:"passwordCharset"`

	NeedsRotation   bool   `json:"needsRotation"`
	LastRotatedTime string `xorm:"varchar(100)" json:"lastRotatedTime"`
	RotationTime    string `xorm:"varchar(100)" json:"rotationTime"`
	RotationState   string `xorm:"varchar(100)" json:"rotationState"`
	RotationMessage string `xorm:"varchar(1000)" json:"rotationMessage"`

	IsEnabled bool `json:"isEnabled"`
}

func (account *PrivilegedAccount) GetId() string {
	return fmt.Sprintf("%s/%s", account.Owner, account.Name)
}

// canRotate tells whether Casdoor can change the account's password on the target system
func (account *PrivilegedAccount) canRotate() bool {
	switch account.Type {
	case PamTypeLinux, PamTypeMysql, PamTypePostgresql, PamTypeLdap, PamTypeAd:
		return true
	}
	return false
}

func getPrivilegedAccount(owner string, name string) (*PrivilegedAccount, error) {
	if owner == "" || name == "" {
		return nil, nil
	}

	account := PrivilegedAccount{Owner: owner, Name: name}
	existed, err := ormer.Engine.Get(&account)
	if err != nil {
		return nil, err
	}
	if existed {
		return &account, nil
	}
	return nil, nil
}

func (account *PrivilegedAccount) getSecret() (string, error) {
	return decryptField(account.Owner, "privilegedAccount.secret", account.Secret)
}

func (account *PrivilegedAccount) getAdminSecret() (string, error) {
	return decryptField(account.Owner, "privilegedAccount.adminSecret", account.AdminSecret)
}

func (account *PrivilegedAccount) getPendingSecret() (string, error) {
	return decryptField(account.Owner, "privilegedAccount.secret", account.PendingSecret)
}

// PamAccountView is what a user who may request an account sees of it
type PamAccountView struct {
	Name               string   `json:"name"`
	DisplayName        string   `json:"displayName"`
	Description        string   `json:"description"`
	Type               string   `json:"type"`
	Host               string   `json:"host"`
	Port               int      `json:"port"`
	Username           string   `json:"username"`
	Role               string   `json:"role"`
	RequireApproval    bool     `json:"requireApproval"`
	MaxCheckoutMinutes int      `json:"maxCheckoutMinutes"`
	Approvers          []string `json:"approvers"`
}
