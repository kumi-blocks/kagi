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

// MagicLink is a one-time sign-in link that was mailed to an email address. Only the
// hash of the token is stored, so the link in the mailbox is the only copy of the
// secret, and only the hash of the sign-in session's secret, which ties the link to
// the browser that asked for it.
type MagicLink struct {
	Owner       string `xorm:"varchar(100) notnull pk" json:"owner"`
	Name        string `xorm:"varchar(100) notnull pk" json:"name"`
	CreatedTime string `xorm:"varchar(100)" json:"createdTime"`

	Application string `xorm:"varchar(100) notnull" json:"application"`
	Email       string `xorm:"varchar(100) index notnull" json:"email"`
	RemoteAddr  string `xorm:"varchar(100)" json:"remoteAddr"`
	TokenHash   string `xorm:"varchar(100) index notnull" json:"-"`
	SessionHash string `xorm:"varchar(100) notnull" json:"-"`
	Time        int64  `xorm:"notnull" json:"time"`
	IsUsed      bool   `xorm:"notnull" json:"isUsed"`
}
