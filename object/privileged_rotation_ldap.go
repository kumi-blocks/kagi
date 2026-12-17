//go:build !kumi

// Copyright 2021 The Casdoor Authors. All Rights Reserved.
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
	"crypto/tls"
	"fmt"
	"net"

	"github.com/go-ldap/ldap/v3"
)

func dialPamLdap(account *PrivilegedAccount, bindDn string, password string) (*ldap.Conn, error) {
	address := pamAddress(account, 636)
	tlsConfig := &tls.Config{ServerName: account.Host, InsecureSkipVerify: account.SkipTlsVerify, MinVersion: tls.VersionTLS12} // #nosec G402 -- set by the admin for an internal CA
	conn, err := ldap.DialURL("ldaps://"+address, ldap.DialWithTLSConfig(tlsConfig), ldap.DialWithDialer(&net.Dialer{Timeout: pamRotationTimeout}))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(pamRotationTimeout)
	if err = conn.Bind(bindDn, password); err != nil {
		conn.Close()
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, &pamLoginError{err: err}
		}
		return nil, err
	}
	return conn, nil
}

// rotateLdapPassword changes the password over LDAPS: the unicodePwd attribute for Active Directory (a reset by the
// admin, or a delete and add of the old and new value by the account itself), the password modify extended operation
// otherwise. The username is the DN of the account.
func rotateLdapPassword(account *PrivilegedAccount, credentials *pamCredentials) error {
	self := account.AdminUsername == ""
	bindDn, password := account.AdminUsername, credentials.admin
	if self {
		bindDn, password = account.Username, credentials.old
	}
	conn, err := dialPamLdap(account, bindDn, password)
	if err != nil {
		return err
	}
	defer conn.Close()

	if err = credentials.beforeChange(); err != nil {
		return err
	}
	if account.Type == PamTypeAd {
		request := ldap.NewModifyRequest(account.Username, nil)
		if self {
			request.Delete("unicodePwd", []string{encodeAdPassword(credentials.old)})
			request.Add("unicodePwd", []string{encodeAdPassword(credentials.newSecret)})
		} else {
			request.Replace("unicodePwd", []string{encodeAdPassword(credentials.newSecret)})
		}
		err = conn.Modify(request)
	} else {
		old := ""
		if self {
			old = credentials.old
		}
		_, err = conn.PasswordModify(ldap.NewPasswordModifyRequest(account.Username, old, credentials.newSecret))
	}
	if err != nil {
		return err
	}

	verifier, err := dialPamLdap(account, account.Username, credentials.newSecret)
	if err != nil {
		return fmt.Errorf("the password was changed but signing in with it failed: %s", err.Error())
	}
	verifier.Close()
	return nil
}
