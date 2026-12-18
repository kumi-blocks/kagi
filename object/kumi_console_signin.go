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

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kumi-blocks/kagi/i18n"
	"github.com/kumi-blocks/kagi/util"
)

// The console signs people in through Kagi's own API (ADR 30): the person gives only the email, and the one person of
// a tenant with that email is the account. The email is unique among the tenants' people, the organizations of the
// installation and the apps left out.

const (
	SigninReasonAmbiguousEmail = "ambiguous-email"

	kumiConsoleUserType     = "normal-user"
	kumiConsolePasswordType = "bcrypt"
	kumiConsoleUserFilter   = "type = 'normal-user' AND owner NOT IN ('built-in', 'admin') AND email <> ''"
)

func NormalizeKumiConsoleEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// FindKumiConsoleUsers answers the tenants' people with the email: none, one or, while the installation still has
// repeated emails, more.
func FindKumiConsoleUsers(email string) ([]*User, error) {
	email = NormalizeKumiConsoleEmail(email)
	users := []*User{}
	if email == "" {
		return users, nil
	}
	err := ormer.Engine.Where("lower(email) = ? and type = ? and owner <> ? and owner <> ?", email, kumiConsoleUserType, "built-in", "admin").Find(&users)
	return users, err
}

// IsKumiConsoleEmailTaken says a person of any tenant already has the email.
func IsKumiConsoleEmailTaken(email string) (bool, error) {
	users, err := FindKumiConsoleUsers(email)
	return len(users) > 0, err
}

// CheckKumiConsolePassword checks the password of the one person with the email. It answers the people it found, for
// the audit of their tenants, and whether the password must change before anything else; a refusal is a SigninError
// whose reason the client never sees. An unknown, repeated or disabled email spends the time of a password check,
// so the answer and its time are those of a wrong password.
func CheckKumiConsolePassword(email string, password string, lang string) ([]*User, bool, error) {
	users, err := FindKumiConsoleUsers(email)
	if err != nil {
		return nil, false, err
	}
	incorrect := i18n.Translate(lang, "check:password or code is incorrect")
	switch {
	case len(users) == 0:
		spendPasswordCheckOfType(kumiConsolePasswordType, "", password)
		return users, false, newSigninError(SigninReasonUserNotFound, incorrect)
	case len(users) > 1:
		spendPasswordCheckOfType(kumiConsolePasswordType, "", password)
		return users, false, newSigninError(SigninReasonAmbiguousEmail, incorrect)
	}
	user := users[0]
	if user.IsDeleted || user.IsForbidden || user.Tag == "guest-user" || user.Ldap != "" {
		spendPasswordCheckOfType(kumiConsolePasswordType, "", password)
		return users, false, newSigninError(SigninReasonAccountDisabled, incorrect)
	}
	if err = CheckPassword(user, password, lang); err != nil {
		return users, false, err
	}
	return users, user.NeedUpdatePassword || checkPasswordExpired(user, lang) != nil, nil
}

// ChangeKumiConsolePassword replaces the password the person just proved with a new one the organization's policy
// accepts, and completes a temporary password. It answers why the policy refuses the new one, or "".
func ChangeKumiConsolePassword(user *User, newPassword string, lang string) (string, error) {
	return setKumiConsolePassword(user, newPassword, lang, nil)
}

// ResetKumiConsolePassword sets the password of a person who proved the email of the account by the reset link
// (ADR 30 phase B), with the same policy, and then ends what the old password opened: the person's tokens expire,
// so no refresh token goes on, and the count of wrong passwords starts again.
func ResetKumiConsolePassword(user *User, newPassword string, lang string) (string, error) {
	return setKumiConsolePassword(user, newPassword, lang, func() error {
		if _, err := ExpireTokenByUser(user.Owner, user.Name); err != nil {
			return err
		}
		return resetUserSigninErrorTimes(user)
	})
}

func setKumiConsolePassword(user *User, newPassword string, lang string, after func() error) (string, error) {
	organization, err := GetOrganizationByUser(user)
	if err != nil {
		return "", err
	}
	if organization == nil {
		return "", fmt.Errorf("the organization of user %s does not exist", user.GetId())
	}
	if msg := CheckPasswordComplexity(user, newPassword, lang); msg != "" {
		return msg, nil
	}
	msg, err := CheckPasswordReuse(user, newPassword, organization, lang)
	if err != nil || msg != "" {
		return msg, err
	}
	if err = user.AddPasswordHistory(organization); err != nil {
		return "", err
	}
	user.Password = newPassword
	user.UpdateUserPassword(organization)
	user.NeedUpdatePassword = false
	user.LastChangePasswordTime = util.GetCurrentTime()
	columns := []string{"password", "password_salt", "need_update_password", "password_type", "last_change_password_time"}
	if _, err = UpdateUser(user.GetId(), user, append(columns, CompleteKumiTemporaryPassword(user)...), false); err != nil {
		return "", err
	}
	if after != nil {
		return "", after()
	}
	return "", nil
}

// ClearKumiConsolePassword makes the person's password unusable with a random one nobody is told, when the tenant
// requires SSO (ADR 34 point 4); the sessions stay until they expire.
func ClearKumiConsolePassword(user *User) error {
	organization, err := GetOrganizationByUser(user)
	if err != nil {
		return err
	}
	if organization == nil {
		return fmt.Errorf("the organization of user %s does not exist", user.GetId())
	}
	user.Password = util.GenerateId() + util.GenerateId()
	user.UpdateUserPassword(organization)
	user.NeedUpdatePassword = false
	user.TemporaryPasswordExpiresAt = ""
	columns := []string{"password", "password_salt", "need_update_password", "password_type", "temporary_password_expires_at"}
	_, err = UpdateUser(user.GetId(), user, columns, false)
	return err
}

// InitiateKumiTotp draws the TOTP secret of an enrolment, labelled with the tenant's console.
func InitiateKumiTotp(user *User) (*MfaProps, error) {
	organization, err := GetOrganizationByUser(user)
	if err != nil {
		return nil, err
	}
	issuer, account := ReadKumiTotpLabel(organization, user)
	return GetMfaUtil(TotpType, nil).Initiate(account, issuer)
}

// EnableKumiTotp enrols the secret the server kept once the person proves a passcode of it, and answers the recovery
// codes, shown once.
func EnableKumiTotp(user *User, secret string, passcode string, lang string) ([]string, error) {
	setup := GetMfaUtil(TotpType, &MfaProps{MfaType: TotpType, Secret: secret})
	if err := VerifyMfaWithLimit(user, func() error { return setup.SetupVerify(passcode, lang) }, lang); err != nil {
		return nil, newSigninError(SigninReasonMfaFailed, err.Error())
	}
	codes := []string{util.GenerateUUID()}
	if err := GetMfaUtil(TotpType, &MfaProps{MfaType: TotpType, Secret: secret, RecoveryCodes: codes}).Enable(user); err != nil {
		return nil, err
	}
	return codes, nil
}

// VerifyKumiMfa checks a TOTP passcode or, without one, a recovery code, which is then used up.
func VerifyKumiMfa(user *User, passcode string, recoveryCode string, lang string) error {
	verify := func() error { return MfaRecover(user, recoveryCode) }
	if passcode != "" {
		props := user.GetMfaProps(TotpType, false)
		if !props.Enabled {
			return newSigninError(SigninReasonMfaFailed, "totp is not enabled")
		}
		totp := GetMfaUtil(TotpType, props)
		verify = func() error { return totp.Verify(passcode, lang) }
	}
	if err := VerifyMfaWithLimit(user, verify, lang); err != nil {
		return newSigninError(SigninReasonMfaFailed, err.Error())
	}
	return nil
}

// IssueKumiConsoleCode answers the one-time authorization code of the tenant's console for the person, bound to the
// caller's PKCE challenge, nonce and DPoP key (dpopJkt, ADR 31), valid for ttl, with the amr of the sign-in. The code
// goes to the console's only redirect URI.
func IssueKumiConsoleCode(user *User, clientId string, challenge string, nonce string, dpopJkt string, host string, ttl time.Duration, clientIp string, authMethods []string) (string, error) {
	if dpopJkt == "" {
		return "", errors.New("the console's code needs the thumbprint of its DPoP key")
	}
	application, err := GetApplicationByClientId(clientId)
	if err != nil {
		return "", err
	}
	if application == nil || len(application.RedirectUris) == 0 {
		return "", fmt.Errorf("the console application %s does not exist or has no redirect URI", clientId)
	}
	code, err := GetOAuthCode(user.GetId(), clientId, "", "Password", "code", application.RedirectUris[0], "openid profile", "", nonce, challenge, dpopJkt, "", "",
		time.Now().Unix(), host, "en", authMethods...)
	if err != nil {
		return "", err
	}
	if code.Code == "" {
		return "", errors.New(code.Message)
	}
	expiresAt := time.Now().Add(ttl).Unix()
	if _, err = ormer.Engine.Where("code = ?", code.Code).Cols("code_expire_in").Update(&Token{CodeExpireIn: expiresAt}); err != nil {
		return "", err
	}
	return code.Code, RecordUserSignin(user, clientIp)
}

// checkKumiCodeKey refuses a code asked with a dpop_jkt (RFC 9449 section 10) when the request proves another key or
// none, before the code is used up, so the client can still redeem it with the right proof.
func checkKumiCodeKey(token *Token, dpopJkt string) *TokenError {
	if token.CodeDPoPJkt == "" || subtle.ConstantTimeCompare([]byte(token.CodeDPoPJkt), []byte(dpopJkt)) == 1 {
		return nil
	}
	return &TokenError{Error: "invalid_dpop_proof", ErrorDescription: "the DPoP proof is not of the key the authorization code is bound to"}
}

// ValidateKumiConsoleAssertion verifies a JWT the console signed for clientId with the keys published at jwksUri,
// through the cache of the federated credentials: the issuer and the subject are clientId and the expiry is required.
func ValidateKumiConsoleAssertion(assertion string, clientId string, jwksUri string, leeway time.Duration) (jwt.MapClaims, error) {
	unverified, _, err := jwt.NewParser().ParseUnverified(assertion, jwt.MapClaims{})
	if err != nil {
		return nil, err
	}
	kid, _ := unverified.Header["kid"].(string)
	key, err := getFederatedKey(&FederatedCredential{Issuer: clientId, Subject: clientId, JwksUri: jwksUri}, kid, false)
	if err != nil {
		return nil, err
	}
	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(assertion, claims, func(*jwt.Token) (interface{}, error) { return key, nil },
		jwt.WithValidMethods(federatedSigningMethods), jwt.WithIssuer(clientId), jwt.WithSubject(clientId),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(leeway))
	if err != nil {
		return nil, err
	}
	return claims, nil
}

// KumiRepeatedEmail is an email more than one person of the tenants has.
type KumiRepeatedEmail struct {
	Email string
	Count int
}

// BackfillSignInEmails gives sign_in_email to the tenants' people without one, as a database from before the column
// has. An email more than one person has stays NULL and is answered: those people do not sign in to the console until
// an admin fixes it. It answers how many people it filled.
func BackfillSignInEmails() ([]KumiRepeatedEmail, int, error) {
	rows, err := ormer.Engine.QueryString(`SELECT owner, name, email, sign_in_email FROM "user" WHERE ` + kumiConsoleUserFilter)
	if err != nil {
		return nil, 0, err
	}
	people := map[string][]map[string]string{}
	for _, row := range rows {
		email := NormalizeKumiConsoleEmail(row["email"])
		if email != "" {
			people[email] = append(people[email], row)
		}
	}
	emails := slices.Sorted(maps.Keys(people))
	repeated := []KumiRepeatedEmail{}
	filled := 0
	for _, email := range emails {
		group := people[email]
		if len(group) > 1 {
			repeated = append(repeated, KumiRepeatedEmail{Email: email, Count: len(group)})
			continue
		}
		if group[0]["sign_in_email"] != "" {
			continue
		}
		affected, err := fillSignInEmail(group[0]["owner"], group[0]["name"], email)
		if err != nil {
			return nil, filled, err
		}
		filled += int(affected)
	}
	return repeated, filled, nil
}

func fillSignInEmail(owner string, name string, email string) (int64, error) {
	result, err := ormer.Engine.Exec(`UPDATE "user" SET sign_in_email = ? WHERE owner = ? AND name = ? AND sign_in_email IS NULL `+
		`AND NOT EXISTS (SELECT 1 FROM "user" WHERE sign_in_email = ?)`, email, owner, name, email)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
