package domain

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// ConsoleClientID is the platform's sign-in client (ADR 30 point 3): the console's BFF before it knows the tenant.
// It is no app of the identity provider; the tokens still come from the tenant's <tid>.console.
const ConsoleClientID = "console"

// TotpMethod is the only second factor of the console's sign-in for now.
const TotpMethod = "app"

type SignInStage string

const (
	SignInStageMFA            SignInStage = "mfa"
	SignInStageMFASetup       SignInStage = "mfa_setup"
	SignInStagePasswordChange SignInStage = "password_change"
	// SignInStageDone ends the flow without a second factor: the tenant turned it off (ADR 32).
	SignInStageDone SignInStage = "done"
)

const FirstFactorPassword = "pwd"

// SignInFlow is a console sign-in between the password and the code (ADR 30 point 1): Kagi keeps only the hash of
// its token, and the flow ends at ExpiresAt whatever happens in it.
type SignInFlow struct {
	IDHash        []byte
	Stage         SignInStage
	TenantID      ids.UUID
	UserID        ids.UUID
	FirstFactor   string
	CodeChallenge string
	Nonce         string
	// DPoPJkt is the thumbprint of the console's DPoP key, which the code is bound to (ADR 31, RFC 9449 section 10).
	DPoPJkt string
	// StepUp says the console answers a product's challenge for a recent second factor: the flow asks it whatever the
	// tenant's policy (ADR 40).
	StepUp bool
	// ProviderName, SSODomain, IDPStateHash, IDPNonce and IDPVerifier are the request to the tenant's provider of a
	// flow at sso: the provider, the verified domain of the email, the hash of the state, which is taken once, the
	// nonce of the id token and the sealed PKCE verifier (ADR 34 point 1).
	ProviderName string
	SSODomain    string
	IDPStateHash []byte
	IDPNonce     string
	IDPVerifier  []byte
	// PendingSecret is the TOTP secret of an enrolment, sealed by Kagi's key port; it never leaves the server.
	PendingSecret []byte
	ClientIP      string
	Attempts      int
	ExpiresAt     time.Time
}

// SignInClient is the browser behind the console, as the console's signed assertion states it.
type SignInClient struct {
	IP        string
	UserAgent string
}

// SignInAccount is the person an email signs in as.
type SignInAccount struct {
	TenantID    ids.UUID
	UserID      ids.UUID
	MFAEnrolled bool
	Email       string
	Disabled    bool
	BreakGlass  bool
}

type SignInReason string

const (
	SignInReasonNone             SignInReason = ""
	SignInReasonUnknownEmail     SignInReason = "unknown_email"
	SignInReasonAmbiguousEmail   SignInReason = "ambiguous_email"
	SignInReasonWrongPassword    SignInReason = "wrong_password"
	SignInReasonDisabled         SignInReason = "disabled"
	SignInReasonLocked           SignInReason = "locked"
	SignInReasonTemporaryExpired SignInReason = "temporary_password_expired"
)

// SignInCheck is the result of a password: the people with the email, for the audit of their tenants, and why it
// was refused. MustChangePassword says the password must change before the second factor.
type SignInCheck struct {
	Accounts           []SignInAccount
	Reason             SignInReason
	MustChangePassword bool
}

type TotpSetup struct {
	Secret       string
	OtpauthURL   string
	SealedSecret []byte
}

// SignInCodeRequest asks for the authorization code of the tenant's console that ends a sign-in.
type SignInCodeRequest struct {
	Account       SignInAccount
	CodeChallenge string
	Nonce         string
	DPoPJkt       string
	FirstFactor   string
	// SecondFactor says the flow checked the second factor; without it the token's amr has only the first.
	SecondFactor bool
	ClientIP     string
	TTL          time.Duration
}

type SignInCode struct {
	Code     string
	ClientID string
}

// SignInAuthority is what the identity provider decides in a console sign-in: the password, its change, the
// second factor and the code. A wrong passcode or recovery code is ErrMfaFailed,
// and a right passcode already used is ErrMfaCodeUsed.
type SignInAuthority interface {
	FindSignInAccounts(ctx context.Context, email string) ([]SignInAccount, error)
	CheckSignInPassword(ctx context.Context, email, password string) (SignInCheck, error)
	FindSignInAccount(ctx context.Context, tenantID, userID ids.UUID) (SignInAccount, error)
	// ChangeSignInPassword answers why the tenant's policy refuses the new password, or "".
	ChangeSignInPassword(ctx context.Context, account SignInAccount, newPassword string) (string, error)
	StartTotpSetup(ctx context.Context, account SignInAccount) (TotpSetup, error)
	// ConfirmTotpSetup enrols the sealed secret once the passcode proves it and answers the recovery codes.
	ConfirmTotpSetup(ctx context.Context, account SignInAccount, sealedSecret []byte, passcode string) ([]string, error)
	VerifySignInMFA(ctx context.Context, account SignInAccount, passcode, recoveryCode string) error
	// ResetSignInPassword sets the password of a reset link and expires the person's tokens; it answers why the
	// tenant's policy refuses the new password, or "".
	ResetSignInPassword(ctx context.Context, account SignInAccount, newPassword string) (string, error)
	IssueSignInCode(ctx context.Context, req SignInCodeRequest) (SignInCode, error)
}

// ConsoleClientVerifier checks the assertion the console signs on every call of /v1/sign-in: its key, its audience,
// its lifetime and that its jti was not seen.
type ConsoleClientVerifier interface {
	VerifyConsoleAssertion(ctx context.Context, assertion string) (SignInClient, error)
}

type SignInKeyKind string

const (
	SignInKeyIP       SignInKeyKind = "ip"
	SignInKeyEmail    SignInKeyKind = "email"
	SignInKeyDiscover SignInKeyKind = "discover"
	// SignInKeyReset counts the reset links asked for an email, known or not.
	SignInKeyReset SignInKeyKind = "reset"
)

// SignInAttempt is one try of a sign-in, counted by the hash of its key: the browser's IP or the email, known or not.
type SignInAttempt struct {
	Kind        SignInKeyKind
	KeyHash     []byte
	Failed      bool
	AttemptedAt time.Time
}

// SignInRepository keeps the flows and the attempts of every tenant: the tenant is not known before the password, so
// there is no RLS.
type SignInRepository interface {
	SaveSignInFlow(ctx context.Context, flow SignInFlow) error
	// FindSignInFlow answers NotFound for a flow that does not exist or expired.
	FindSignInFlow(ctx context.Context, idHash []byte, now time.Time) (SignInFlow, error)
	// ConsumeSignInFlow deletes the flow and answers it, so only one call ends it; NotFound as FindSignInFlow.
	ConsumeSignInFlow(ctx context.Context, idHash []byte, now time.Time) (SignInFlow, error)
	// ConsumeSignInState takes the provider's state of a flow at sso once: it answers the flow and clears the state, or
	// NotFound when the flow does not exist, expired or has no such state.
	ConsumeSignInState(ctx context.Context, idHash, stateHash []byte, now time.Time) (SignInFlow, error)
	// IncrementSignInFlowAttempts answers the failed codes of the flow, this one included.
	IncrementSignInFlowAttempts(ctx context.Context, idHash []byte) (int, error)
	DeleteSignInFlow(ctx context.Context, idHash []byte) error
	RecordSignInAttempt(ctx context.Context, attempt SignInAttempt) error
	CountSignInAttempts(ctx context.Context, kind SignInKeyKind, keyHash []byte, since time.Time, onlyFailed bool) (int, error)
	ClearSignInFailures(ctx context.Context, kind SignInKeyKind, keyHash []byte) error
	// SavePasswordReset keeps the reset link of a person in place of the ones the person asked before.
	SavePasswordReset(ctx context.Context, reset PasswordReset) error
	// FindPasswordReset answers the reset link and holds it until the transaction ends, so a second call with the
	// same token waits for the first; NotFound when it does not exist or expired.
	FindPasswordReset(ctx context.Context, tokenHash []byte, now time.Time) (PasswordReset, error)
	DeletePasswordReset(ctx context.Context, tokenHash []byte) error
	// DeleteExpiredSignIns removes the flows and the reset links that expired and the attempts older than
	// attemptsBefore.
	DeleteExpiredSignIns(ctx context.Context, now, attemptsBefore time.Time) (int64, error)
}

// SignInLimits are the times and the limits of the console sign-in (ADR 30 point 4).
type SignInLimits struct {
	FlowTTL          time.Duration
	CodeTTL          time.Duration
	IPAttempts       int
	IPWindow         time.Duration
	EmailFailures    int
	EmailWindow      time.Duration
	FlowMFAAttempts  int
	DiscoverAttempts int
	DiscoverWindow   time.Duration
}

func NormalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// HashSignInKey is the SHA-256 of a sign-in key: a flow token, an IP or a normalized email.
func HashSignInKey(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}
