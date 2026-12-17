//go:build kumi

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

import "errors"

// Kagi is built with the kumi tag (ADR 14): the LDAP and RADIUS clients of the identity provider are not compiled.
// These stand in for the upstream functions the rest of the package calls, and refuse.
var errKumiWithoutLdapRadius = errors.New("LDAP and RADIUS are not part of Kagi")

func CheckLdapUserPassword(_ *User, _ string, _ string, _ ...bool) error {
	return errKumiWithoutLdapRadius
}

func rotateLdapPassword(_ *PrivilegedAccount, _ *pamCredentials) error {
	return errKumiWithoutLdapRadius
}

func NewRadiusMfaUtil(_ *MfaProps) MfaInterface {
	return nil
}

type ActiveDirectorySyncerProvider struct {
	Syncer *Syncer
}

func (p *ActiveDirectorySyncerProvider) InitAdapter() error { return errKumiWithoutLdapRadius }

func (p *ActiveDirectorySyncerProvider) GetOriginalUsers() ([]*OriginalUser, error) {
	return nil, errKumiWithoutLdapRadius
}

func (p *ActiveDirectorySyncerProvider) GetOriginalGroups() ([]*OriginalGroup, error) {
	return nil, errKumiWithoutLdapRadius
}

func (p *ActiveDirectorySyncerProvider) GetOriginalUserGroups(_ string) ([]string, error) {
	return nil, errKumiWithoutLdapRadius
}

func (p *ActiveDirectorySyncerProvider) AddUser(_ *OriginalUser) (bool, error) {
	return false, errKumiWithoutLdapRadius
}

func (p *ActiveDirectorySyncerProvider) UpdateUser(_ *OriginalUser) (bool, error) {
	return false, errKumiWithoutLdapRadius
}

func (p *ActiveDirectorySyncerProvider) TestConnection() error { return errKumiWithoutLdapRadius }

func (p *ActiveDirectorySyncerProvider) Close() error { return nil }

func InitLdapAutoSynchronizer() {}

// CheckLdapPasswordForget lets every user through: no Kagi user comes from LDAP.
func CheckLdapPasswordForget(user *User) error {
	if user == nil || user.Ldap == "" {
		return nil
	}
	return errKumiWithoutLdapRadius
}

func ResetLdapPassword(_ *User, _ string, _ string, _ string) error {
	return errKumiWithoutLdapRadius
}
