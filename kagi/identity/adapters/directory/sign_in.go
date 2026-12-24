package directory

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/object"
)

// SignIn implements domain.SignInAuthority with the fork's own checks of the password, the TOTP and the code.
type SignIn struct {
	// host is the issuer's host, which the identity provider reads the iss of the tokens from.
	host string
}

var _ domain.SignInAuthority = (*SignIn)(nil)

func NewSignIn(host string) *SignIn { return &SignIn{host: host} }

func (s *SignIn) FindSignInAccounts(_ context.Context, email string) ([]domain.SignInAccount, error) {
	users, err := object.FindKumiConsoleUsers(email)
	if err != nil {
		return nil, err
	}
	return toSignInAccounts(users), nil
}

func (s *SignIn) CheckSignInPassword(_ context.Context, email, password string) (domain.SignInCheck, error) {
	users, mustChange, err := object.CheckKumiConsolePassword(email, password, lang)
	check := domain.SignInCheck{Accounts: toSignInAccounts(users), MustChangePassword: mustChange}
	if err == nil {
		return check, nil
	}
	var refused *object.SigninError
	if !errors.As(err, &refused) {
		return domain.SignInCheck{}, err
	}
	check.Reason = map[string]domain.SignInReason{
		object.SigninReasonUserNotFound:             domain.SignInReasonUnknownEmail,
		object.SigninReasonAmbiguousEmail:           domain.SignInReasonAmbiguousEmail,
		object.SigninReasonAccountDisabled:          domain.SignInReasonDisabled,
		object.SigninReasonAccountFrozen:            domain.SignInReasonLocked,
		object.SigninReasonTemporaryPasswordExpired: domain.SignInReasonTemporaryExpired,
		object.SigninReasonWrongPassword:            domain.SignInReasonWrongPassword,
	}[refused.Reason]
	if check.Reason == domain.SignInReasonNone {
		check.Reason = domain.SignInReasonWrongPassword
	}
	return check, nil
}

func (s *SignIn) FindSignInAccount(_ context.Context, tenantID, userID ids.UUID) (domain.SignInAccount, error) {
	user, err := s.readUser(tenantID, userID)
	if err != nil {
		return domain.SignInAccount{}, err
	}
	return toSignInAccount(user), nil
}

func (s *SignIn) ChangeSignInPassword(_ context.Context, account domain.SignInAccount, newPassword string) (string, error) {
	user, err := s.readUser(account.TenantID, account.UserID)
	if err != nil {
		return "", err
	}
	return object.ChangeKumiConsolePassword(user, newPassword, lang)
}

func (s *SignIn) StartTotpSetup(_ context.Context, account domain.SignInAccount) (domain.TotpSetup, error) {
	user, err := s.readUser(account.TenantID, account.UserID)
	if err != nil {
		return domain.TotpSetup{}, err
	}
	props, err := object.InitiateKumiTotp(user)
	if err != nil {
		return domain.TotpSetup{}, err
	}
	sealed, err := kumi.Encrypt(kumi.PurposeTotp, account.TenantID.String(), props.Secret)
	if err != nil {
		return domain.TotpSetup{}, err
	}
	return domain.TotpSetup{Secret: props.Secret, OtpauthURL: props.URL, SealedSecret: []byte(sealed)}, nil
}

func (s *SignIn) ConfirmTotpSetup(_ context.Context, account domain.SignInAccount, sealedSecret []byte, passcode string) ([]string, error) {
	user, err := s.readUser(account.TenantID, account.UserID)
	if err != nil {
		return nil, err
	}
	secret, err := kumi.Decrypt(kumi.PurposeTotp, account.TenantID.String(), string(sealedSecret))
	if err != nil {
		return nil, err
	}
	codes, err := object.EnableKumiTotp(user, secret, passcode, lang)
	return codes, toMFAError(err)
}

func (s *SignIn) VerifySignInMFA(_ context.Context, account domain.SignInAccount, passcode, recoveryCode string) error {
	user, err := s.readUser(account.TenantID, account.UserID)
	if err != nil {
		return err
	}
	return toMFAError(object.VerifyKumiMfa(user, passcode, recoveryCode, lang))
}

func (s *SignIn) ResetSignInPassword(_ context.Context, account domain.SignInAccount, newPassword string) (string, error) {
	user, err := s.readUser(account.TenantID, account.UserID)
	if err != nil {
		return "", err
	}
	return object.ResetKumiConsolePassword(user, newPassword, lang)
}

func (s *SignIn) IssueSignInCode(_ context.Context, req domain.SignInCodeRequest) (domain.SignInCode, error) {
	user, err := s.readUser(req.Account.TenantID, req.Account.UserID)
	if err != nil {
		return domain.SignInCode{}, err
	}
	clientID := domain.App{TenantID: req.Account.TenantID, AppID: domain.ConsoleAppID}.ClientID()
	code, err := object.IssueKumiConsoleCode(user, clientID, req.CodeChallenge, req.Nonce, req.DPoPJkt, s.host, req.TTL, req.ClientIP,
		kumi.BuildAuthMethods(req.FirstFactor != domain.FirstFactorPassword, req.SecondFactor))
	if err != nil {
		return domain.SignInCode{}, err
	}
	return domain.SignInCode{Code: code, ClientID: clientID}, nil
}

func (s *SignIn) readUser(tenantID, userID ids.UUID) (*object.User, error) {
	user, err := object.GetUserByUserId(tenantID.String(), userID.String())
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.Newf(errs.NotFound, "user %s not found", userID)
	}
	return user, nil
}

func toMFAError(err error) error {
	var refused *object.SigninError
	if !errors.As(err, &refused) {
		return err
	}
	switch refused.Reason {
	case object.SigninReasonMfaFailed:
		return errs.New(domain.ErrMfaFailed, "")
	case object.SigninReasonMfaCodeUsed:
		return errs.New(domain.ErrMfaCodeUsed, "")
	}
	return err
}

func toSignInAccounts(users []*object.User) []domain.SignInAccount {
	accounts := make([]domain.SignInAccount, 0, len(users))
	for _, u := range users {
		if _, err := ids.Parse(u.Id); err == nil {
			accounts = append(accounts, toSignInAccount(u))
		}
	}
	return accounts
}

func toSignInAccount(u *object.User) domain.SignInAccount {
	tenantID, _ := ids.Parse(u.Owner)
	userID, _ := ids.Parse(u.Id)
	return domain.SignInAccount{
		TenantID: tenantID, UserID: userID, MFAEnrolled: u.TotpSecret != "", Email: u.Email,
		Disabled: u.IsDeleted || u.IsForbidden || u.Tag == "guest-user", BreakGlass: u.BreakGlass,
	}
}

// ConsoleClients implements domain.ConsoleClientVerifier: the console signs with the keys it publishes at the JWKS
// URI the console apps already trust (ADR 29 point C), iss and sub are "console", aud is Kagi's issuer, the lifetime
// is at most maxAge and each jti is taken once by this replica.
type ConsoleClients struct {
	jwksURI string
	issuer  string
	maxAge  time.Duration

	mu   sync.Mutex
	used map[string]time.Time
}

var _ domain.ConsoleClientVerifier = (*ConsoleClients)(nil)

const (
	assertionLeeway = 5 * time.Second
	ClaimClientIP   = "client_ip"
	ClaimUserAgent  = "user_agent"
)

func NewConsoleClients(jwksURI, issuer string, maxAge time.Duration) *ConsoleClients {
	return &ConsoleClients{jwksURI: jwksURI, issuer: issuer, maxAge: maxAge, used: map[string]time.Time{}}
}

func (c *ConsoleClients) VerifyConsoleAssertion(_ context.Context, assertion string) (domain.SignInClient, error) {
	refused := errs.New(errs.Unauthenticated, "the console's client assertion is invalid")
	if assertion == "" {
		return domain.SignInClient{}, refused
	}
	claims, err := object.ValidateKumiConsoleAssertion(assertion, domain.ConsoleClientID, c.jwksURI, assertionLeeway)
	if err != nil {
		return domain.SignInClient{}, errors.Join(refused, err)
	}
	audience, _ := claims.GetAudience()
	expiresAt, _ := claims.GetExpirationTime()
	issuedAt, _ := claims.GetIssuedAt()
	jti, _ := claims["jti"].(string)
	ip, _ := claims[ClaimClientIP].(string)
	userAgent, _ := claims[ClaimUserAgent].(string)
	switch {
	case !slices.Contains(audience, c.issuer):
		return domain.SignInClient{}, errors.Join(refused, errors.New("the audience is not Kagi's issuer"))
	case issuedAt == nil || expiresAt.Sub(issuedAt.Time) > c.maxAge:
		return domain.SignInClient{}, errors.Join(refused, errors.New("the assertion lives longer than "+strconv.Itoa(int(c.maxAge.Seconds()))+"s"))
	case jti == "":
		return domain.SignInClient{}, errors.Join(refused, errors.New("the assertion has no jti"))
	case net.ParseIP(ip) == nil:
		return domain.SignInClient{}, errors.Join(refused, errors.New("the assertion has no client_ip"))
	}
	if !c.useJTI(jti, expiresAt.Add(assertionLeeway)) {
		return domain.SignInClient{}, errors.Join(refused, errors.New("the assertion was already used"))
	}
	return domain.SignInClient{IP: ip, UserAgent: userAgent}, nil
}

func (c *ConsoleClients) useJTI(jti string, until time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for key, expiry := range c.used {
		if now.After(expiry) {
			delete(c.used, key)
		}
	}
	if _, seen := c.used[jti]; seen {
		return false
	}
	c.used[jti] = until
	return true
}

// BackfillAccessColumns moves the profiles, the scopes and the temporary password of a database from before their
// columns (ADR 31 decision 2.3), and answers how many users and applications it changed.
func BackfillAccessColumns(_ context.Context) (int, int, error) {
	return object.BackfillAccessColumns()
}

// BackfillSignInEmails fills the unique sign-in email of the people from before it, and answers the repeated emails
// and how many people it filled (ADR 30 point 2, ADR 31).
func BackfillSignInEmails(_ context.Context) ([]object.KumiRepeatedEmail, int, error) {
	return object.BackfillSignInEmails()
}
