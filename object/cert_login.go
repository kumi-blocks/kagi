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
	"time"
)

// CertLoginPolicy lets the users of an organization sign in with a digital certificate, usually kept in a UKey: the
// certificate must be issued by one of the trusted CAs, and one of its fields is matched against a user attribute
type CertLoginPolicy struct {
	Enabled bool `json:"enabled"`
	// the PEM certificates of the trusted CAs, RSA or ECDSA
	TrustedCas string `json:"trustedCas"`
	// the certificate field that identifies the user, one of CertLoginFields
	CertField string `json:"certField"`
	// the user attribute it is matched against, one of CertLoginUserFields
	UserField string `json:"userField"`
	// optional, the CRLs that the certificate is checked against, separated by commas
	CrlUrl string `json:"crlUrl"`
	// the full URL of /api/login/cert on the port that asks for client certificates, the login page's button goes
	// there, the same origin's /api/login/cert when empty (a reverse proxy passing the client certificate)
	LoginUrl string `json:"loginUrl"`
	// optional, an action of kind "cert" installed from the Marketplace that checks the certificates instead of
	// Casdoor, for the algorithms Casdoor doesn't verify itself
	Verifier string `json:"verifier"`
}

const (
	CertFieldCommonName   = "CN"
	CertFieldSerialNumber = "SERIALNUMBER"
	CertFieldEmail        = "Email"
	CertFieldUid          = "UID"
	CertFieldFingerprint  = "Fingerprint"
)

var CertLoginFields = []string{CertFieldCommonName, CertFieldSerialNumber, CertFieldEmail, CertFieldUid, CertFieldFingerprint}

// CertFingerprintProperty is the user property that binds certificates to a user, by their SHA-256 fingerprints in
// hex separated by commas
const CertFingerprintProperty = "certFingerprint"

var CertLoginUserFields = []string{"name", "idCard", "email", "phone", CertFingerprintProperty}

const SigninMethodCertificate = "Certificate"

// CertLoginTicket is a one-time secret of a certificate sign-in, only its hash is kept: a challenge that a UKey
// signs, or a ticket that the port asking for client certificates hands to the login page after checking the
// certificate
type CertLoginTicket struct {
	Owner       string `xorm:"varchar(100) notnull pk" json:"owner"`
	Name        string `xorm:"varchar(100) notnull pk" json:"name"`
	CreatedTime string `xorm:"varchar(100)" json:"createdTime"`

	Kind        string `xorm:"varchar(20)" json:"kind"`
	Application string `xorm:"varchar(100)" json:"application"`
	User        string `xorm:"varchar(100)" json:"user"`
	Fingerprint string `xorm:"varchar(100)" json:"fingerprint"`
	SecretHash  string `xorm:"varchar(100) index" json:"-"`
	ExpireTime  int64  `json:"expireTime"`
	IsUsed      bool   `json:"isUsed"`
}

const (
	CertLoginKindChallenge = "challenge"
	CertLoginKindTicket    = "ticket"

	CertChallengeTimeout = 5 * time.Minute
	certTicketTimeout    = 2 * time.Minute
)
