package command

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"time"
	"unicode/utf8"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// The console's sign-in through Kagi's API (ADR 30): the email finds the tenant, the password opens a flow, the
// temporary password changes before the second factor is enrolled, and the second factor ends the flow with a
// one-time code of the tenant's console, which the console exchanges at the token endpoint.

// SignInOptions say how an email signs in, by its domain and never by the person (ADR 30 point 4, ADR 34 point 1).
type SignInOptions struct {
	Password bool
	// SSO is the provider of the email's verified domain, or nil.
	SSO     *SignInProvider
	Passkey bool
	// PasswordReset says the installation sends reset links: the console shows "Forgot password".
	PasswordReset bool
}

// SignInStep is where a flow goes after a step, and the token the console calls the next step with.
type SignInStep struct {
	Next      domain.SignInStage
	FlowToken string
	Methods   []string
	// Code ends the sign-in at the password, with Next done, when the tenant turned the second factor off.
	Code domain.SignInCode
}

// SignInResult ends a sign-in: the code of ClientID and, after an enrolment, the recovery codes, answered once.
type SignInResult struct {
	Code          domain.SignInCode
	RecoveryCodes []string
}

const flowTokenBytes = 32

// signInScope is the context of the flows and the attempts, which belong to no tenant: the platform's, as the outbox.
func (d Deps) signInScope(ctx context.Context) context.Context {
	return d.WithTenant(ctx, d.Settings.PlatformTenantID)
}

func (d Deps) checkSignInLimit(ctx context.Context, kind domain.SignInKeyKind, key []byte, limit int, window time.Duration, onlyFailed bool) error {
	if limit <= 0 {
		return nil
	}
	count, err := d.SignIns.CountSignInAttempts(d.signInScope(ctx), kind, key, d.Clock.Now().Add(-window), onlyFailed)
	if err != nil {
		return err
	}
	if count >= limit {
		return errs.New(domain.ErrSignInLocked, "")
	}
	return nil
}

func (d Deps) recordSignInAttempt(ctx context.Context, kind domain.SignInKeyKind, key []byte, failed bool) error {
	return d.UoW.RunInTx(d.signInScope(ctx), func(ctx context.Context) error {
		return d.SignIns.RecordSignInAttempt(ctx, domain.SignInAttempt{Kind: kind, KeyHash: key, Failed: failed, AttemptedAt: d.Clock.Now()})
	})
}

// checkCodeAttempt counts a passcode or recovery code against the browser's IP, as a password is.
func (d Deps) checkCodeAttempt(ctx context.Context, client domain.SignInClient) error {
	limits, key := d.Settings.SignIn, domain.HashSignInKey(client.IP)
	if err := d.checkSignInLimit(ctx, domain.SignInKeyIP, key, limits.IPAttempts, limits.IPWindow, false); err != nil {
		return err
	}
	return d.recordSignInAttempt(ctx, domain.SignInKeyIP, key, false)
}

// auditSignIn writes the sign-in into the audit of the person's tenant, with the browser's IP and the console as the
// client; cause makes it a failure with its code.
func (d Deps) auditSignIn(ctx context.Context, account domain.SignInAccount, client domain.SignInClient, action string, cause error) {
	d.auditSignInWith(ctx, account, client, action, cause, nil)
}

func (d Deps) auditSignInWith(ctx context.Context, account domain.SignInAccount, client domain.SignInClient, action string, cause error, details map[string]any) {
	c := change{
		actor:  domain.Actor{Subject: account.UserID.String(), ClientID: domain.ConsoleClientID, Caller: auth.CallerPerson, Channel: domain.ChannelAPI, IP: client.IP},
		action: action, targetType: domain.TargetUser, targetID: account.UserID.String(), details: details,
	}
	scope := d.WithTenant(ctx, account.TenantID)
	if cause != nil {
		d.recordFailure(scope, c, cause)
		return
	}
	if err := d.finish(scope, c, nil, nil); err != nil {
		d.Logger.WarnContext(ctx, "audit of the sign-in not recorded", "action", action, "error", err)
	}
}

func (d Deps) findSignInFlow(ctx context.Context, token string, stage domain.SignInStage) (domain.SignInFlow, domain.SignInAccount, error) {
	flow, err := d.SignIns.FindSignInFlow(d.signInScope(ctx), domain.HashSignInKey(token), d.Clock.Now())
	if errs.HasCode(err, errs.NotFound) || (err == nil && flow.Stage != stage) {
		err = errs.New(domain.ErrFlowExpired, "")
	}
	if err != nil {
		return domain.SignInFlow{}, domain.SignInAccount{}, err
	}
	account, err := d.SignIn.FindSignInAccount(ctx, flow.TenantID, flow.UserID)
	if errs.HasCode(err, errs.NotFound) || (err == nil && account.Disabled) {
		err = errs.New(domain.ErrFlowExpired, "")
	}
	return flow, account, err
}

func (d Deps) saveSignInFlow(ctx context.Context, flow domain.SignInFlow) error {
	return d.UoW.RunInTx(d.signInScope(ctx), func(ctx context.Context) error { return d.SignIns.SaveSignInFlow(ctx, flow) })
}

// failSignInMFA counts a wrong code in the flow and ends the flow at the limit. A code already used is audited and not
// counted: the person waits for the next one in the same flow. Any other error passes as it is.
func (d Deps) failSignInMFA(ctx context.Context, flow domain.SignInFlow, account domain.SignInAccount, client domain.SignInClient, cause error) error {
	if errs.HasCode(cause, domain.ErrMfaCodeUsed) {
		d.auditSignIn(ctx, account, client, domain.ActionSignInFailed, cause)
		return cause
	}
	if !errs.HasCode(cause, domain.ErrMfaFailed) {
		return cause
	}
	refused := errs.New(domain.ErrMfaFailed, "")
	d.auditSignIn(ctx, account, client, domain.ActionSignInFailed, refused)
	err := d.UoW.RunInTx(d.signInScope(ctx), func(ctx context.Context) error {
		attempts, err := d.SignIns.IncrementSignInFlowAttempts(ctx, flow.IDHash)
		if err != nil || attempts < d.Settings.SignIn.FlowMFAAttempts {
			return err
		}
		return d.SignIns.DeleteSignInFlow(ctx, flow.IDHash)
	})
	if err != nil && !errs.HasCode(err, errs.NotFound) {
		return err
	}
	return refused
}

// finishSignIn ends the flow once and answers the code of the tenant's console, with the amr of the factors checked. The
// person's entry in the tenant is in the transaction of the code: a sign-in the engine refuses enters nothing.
func (d Deps) finishSignIn(ctx context.Context, flow domain.SignInFlow, account domain.SignInAccount, client domain.SignInClient, secondFactor bool) (domain.SignInCode, error) {
	var code domain.SignInCode
	err := d.UoW.RunInTx(d.signInScope(ctx), func(ctx context.Context) error {
		if _, err := d.SignIns.ConsumeSignInFlow(ctx, flow.IDHash, d.Clock.Now()); err != nil {
			return err
		}
		if err := d.recordEntry(ctx, account); err != nil {
			return err
		}
		var err error
		code, err = d.SignIn.IssueSignInCode(ctx, domain.SignInCodeRequest{
			Account: account, CodeChallenge: flow.CodeChallenge, Nonce: flow.Nonce, DPoPJkt: flow.DPoPJkt, FirstFactor: flow.FirstFactor,
			SecondFactor: secondFactor, ClientIP: client.IP, TTL: d.Settings.SignIn.CodeTTL,
		})
		return err
	})
	if errs.HasCode(err, errs.NotFound) {
		err = errs.New(domain.ErrFlowExpired, "")
	}
	if err != nil {
		return domain.SignInCode{}, err
	}
	var details map[string]any
	if flow.ProviderName != "" {
		details = map[string]any{"provider": flow.ProviderName, "amr": flow.FirstFactor}
	}
	d.auditSignInWith(ctx, account, client, domain.ActionSignInSucceeded, nil, details)
	return code, nil
}

func (d Deps) recordEntry(ctx context.Context, account domain.SignInAccount) error {
	return d.UoW.RunInTx(d.WithTenant(ctx, account.TenantID), func(ctx context.Context) error {
		return d.Tenants.RecordEntry(ctx, account.TenantID, account.UserID, d.Clock.Now())
	})
}

func generateFlowToken() (string, error) {
	b := make([]byte, flowTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

type DiscoverSignInInput struct {
	Client domain.SignInClient
	Email  string
}

type DiscoverSignIn struct{ d Deps }

func NewDiscoverSignIn(d Deps) *DiscoverSignIn { return &DiscoverSignIn{d: d} }

// Execute answers the same for every email of a domain, known or not: a password, no passkey, the provider of the
// email's verified domain (ADR 34), and the reset when the installation has its provider. It fails open: a lookup of
// the domain that fails answers no SSO. Only the browser's IP is limited.
func (uc *DiscoverSignIn) Execute(ctx context.Context, in DiscoverSignInInput) (options SignInOptions, err error) {
	ctx, span := startSpan(ctx, "discover_sign_in")
	defer func() { endSpan(span, err) }()

	limits, key := uc.d.Settings.SignIn, domain.HashSignInKey(in.Client.IP)
	if err = uc.d.checkSignInLimit(ctx, domain.SignInKeyDiscover, key, limits.DiscoverAttempts, limits.DiscoverWindow, false); err != nil {
		return SignInOptions{}, err
	}
	if err = uc.d.recordSignInAttempt(ctx, domain.SignInKeyDiscover, key, false); err != nil {
		return SignInOptions{}, err
	}
	reset, err := uc.d.Mailer.HasProvider(ctx)
	if err != nil {
		return SignInOptions{}, err
	}
	options = SignInOptions{Password: true, PasswordReset: reset}
	target, ok, err := uc.d.findSSO(ctx, in.Email)
	if err != nil {
		uc.d.Logger.WarnContext(ctx, "console sign-in discover answered without SSO", "error", err)
		return options, nil
	}
	if !ok {
		return options, nil
	}
	options.SSO = &SignInProvider{Name: target.provider.Name, DisplayName: target.provider.DisplayName}
	required, err := uc.d.readSSORequired(ctx, target.tenantID)
	if err != nil {
		uc.d.Logger.WarnContext(ctx, "console sign-in discover answered the password", "error", err)
	}
	options.Password = !required
	return options, nil
}

type SignInWithPasswordInput struct {
	Client        domain.SignInClient
	Email         string
	Password      string
	CodeChallenge string
	Nonce         string
	DPoPJkt       string
	StepUp        bool
}

type SignInWithPassword struct{ d Deps }

func NewSignInWithPassword(d Deps) *SignInWithPassword { return &SignInWithPassword{d: d} }

// Execute checks the password of the one person with the email and opens the flow of the next step. A wrong
// password, an unknown, repeated or disabled email answer one error, in the time of a password check; an expired
// temporary password and an unavailable tenant are told only after the right password.
func (uc *SignInWithPassword) Execute(ctx context.Context, in SignInWithPasswordInput) (step SignInStep, err error) {
	ctx, span := startSpan(ctx, "sign_in_with_password")
	defer func() { endSpan(span, err) }()

	email := domain.NormalizeEmail(in.Email)
	emailKey, ipKey := domain.HashSignInKey(email), domain.HashSignInKey(in.Client.IP)
	limits := uc.d.Settings.SignIn
	err = uc.d.checkSignInLimit(ctx, domain.SignInKeyIP, ipKey, limits.IPAttempts, limits.IPWindow, false)
	if err == nil {
		err = uc.d.checkSignInLimit(ctx, domain.SignInKeyEmail, emailKey, limits.EmailFailures, limits.EmailWindow, true)
	}
	if errs.HasCode(err, domain.ErrSignInLocked) {
		uc.auditLock(ctx, email, emailKey, in.Client)
	}
	if err != nil {
		return SignInStep{}, err
	}
	if err = uc.d.recordSignInAttempt(ctx, domain.SignInKeyIP, ipKey, false); err != nil {
		return SignInStep{}, err
	}
	check, err := uc.d.SignIn.CheckSignInPassword(ctx, email, in.Password)
	if err != nil {
		return SignInStep{}, err
	}
	if check.Reason != domain.SignInReasonNone {
		return SignInStep{}, uc.refuse(ctx, emailKey, in.Client, check)
	}
	account := check.Accounts[0]
	if err = uc.checkSSORequired(ctx, account, in.Client); err != nil {
		return SignInStep{}, err
	}
	err = uc.d.checkTenant(ctx, account)
	if err == nil {
		err = uc.d.checkAllowlist(ctx, account, in.Client)
	}
	if err != nil {
		uc.d.auditSignIn(ctx, account, in.Client, domain.ActionSignInFailed, err)
		return SignInStep{}, err
	}
	err = uc.d.UoW.RunInTx(uc.d.signInScope(ctx), func(ctx context.Context) error {
		return uc.d.SignIns.ClearSignInFailures(ctx, domain.SignInKeyEmail, emailKey)
	})
	if err != nil {
		return SignInStep{}, err
	}
	return uc.openFlow(ctx, in, account, check.MustChangePassword)
}

// checkSSORequired lets only the emergency access sign in by password in a tenant that requires SSO, and audits it;
// the others have no usable password, so this refusal is the one of a wrong password (ADR 34 point 4).
func (uc *SignInWithPassword) checkSSORequired(ctx context.Context, account domain.SignInAccount, client domain.SignInClient) error {
	required, err := uc.d.readSSORequired(ctx, account.TenantID)
	if err != nil || !required {
		return err
	}
	if !account.BreakGlass {
		refused := errs.New(domain.ErrSignInFailed, "")
		uc.d.auditSignInWith(ctx, account, client, domain.ActionSignInFailed, refused, map[string]any{"reason": "sso_required"})
		return refused
	}
	uc.d.auditSignIn(ctx, account, client, domain.ActionSignInBreakGlass, nil)
	return nil
}

func (uc *SignInWithPassword) openFlow(ctx context.Context, in SignInWithPasswordInput, account domain.SignInAccount, mustChange bool) (SignInStep, error) {
	token, err := generateFlowToken()
	if err != nil {
		return SignInStep{}, err
	}
	flow := domain.SignInFlow{
		IDHash: domain.HashSignInKey(token), Stage: domain.SignInStagePasswordChange, TenantID: account.TenantID, UserID: account.UserID,
		FirstFactor: domain.FirstFactorPassword, CodeChallenge: in.CodeChallenge, Nonce: in.Nonce, DPoPJkt: in.DPoPJkt, StepUp: in.StepUp,
		ClientIP: in.Client.IP, ExpiresAt: uc.d.Clock.Now().Add(uc.d.Settings.SignIn.FlowTTL),
	}
	if !mustChange {
		return uc.d.moveToSecondFactor(ctx, flow, token, account, in.Client)
	}
	if err = uc.d.saveSignInFlow(ctx, flow); err != nil {
		return SignInStep{}, err
	}
	return SignInStep{Next: flow.Stage, FlowToken: token, Methods: []string{domain.TotpMethod}}, nil
}

// moveToSecondFactor sends the flow to the code, or to the enrolment of one, when the second factor is required;
// otherwise the flow ends here, also for who enrolled one (ADR 32), with the amr of the first factor only.
func (d Deps) moveToSecondFactor(ctx context.Context, flow domain.SignInFlow, token string, account domain.SignInAccount, client domain.SignInClient) (SignInStep, error) {
	required, err := d.isSecondFactorRequired(ctx, flow, account)
	if err != nil {
		return SignInStep{}, err
	}
	flow.Stage = domain.SignInStageMFA
	if !account.MFAEnrolled {
		flow.Stage = domain.SignInStageMFASetup
	}
	if err = d.saveSignInFlow(ctx, flow); err != nil {
		return SignInStep{}, err
	}
	if !required {
		code, err := d.finishSignIn(ctx, flow, account, client, false)
		if err != nil {
			return SignInStep{}, err
		}
		return SignInStep{Next: domain.SignInStageDone, Methods: []string{}, Code: code}, nil
	}
	return SignInStep{Next: flow.Stage, FlowToken: token, Methods: []string{domain.TotpMethod}}, nil
}

// isSecondFactorRequired says whether the flow proves the second factor: always in a step-up (ADR 40) and for the
// emergency access of a tenant that requires SSO (ADR 34 point 4), and by the tenant's policy for everyone else.
func (d Deps) isSecondFactorRequired(ctx context.Context, flow domain.SignInFlow, account domain.SignInAccount) (bool, error) {
	if flow.StepUp {
		return true, nil
	}
	policy, err := d.Directory.FindMFAPolicy(ctx, account.TenantID)
	if err != nil {
		return false, err
	}
	if policy != domain.MFAPolicyOptional {
		return true, nil
	}
	if !account.BreakGlass {
		return false, nil
	}
	return d.readSSORequired(ctx, account.TenantID)
}

// checkAllowlist lets the person in only from the networks of the tenant's console allowlist (ADR 32); the browser's
// IP is the assertion's client_ip.
func (d Deps) checkAllowlist(ctx context.Context, account domain.SignInAccount, client domain.SignInClient) error {
	allowlist, err := d.Directory.FindIPAllowlist(ctx, account.TenantID)
	if err != nil {
		return err
	}
	if !allowlist.Allows(domain.AllowlistConsole, client.IP) {
		return errs.New(domain.ErrIPNotAllowed, "")
	}
	return nil
}

// checkTenant lets only a provisioned and active tenant sign in.
func (d Deps) checkTenant(ctx context.Context, account domain.SignInAccount) error {
	tenant, err := d.Tenants.GetTenant(d.signInScope(ctx), account.TenantID)
	if errs.HasCode(err, errs.NotFound) || (err == nil && !tenant.IsUsable()) {
		return errs.New(domain.ErrTenantUnavailable, "")
	}
	return err
}

func (uc *SignInWithPassword) refuse(ctx context.Context, emailKey []byte, client domain.SignInClient, check domain.SignInCheck) error {
	refused := errs.New(domain.ErrSignInFailed, "")
	action := domain.ActionSignInFailed
	switch check.Reason {
	case domain.SignInReasonLocked:
		refused, action = errs.New(domain.ErrSignInLocked, ""), domain.ActionSignInLocked
	case domain.SignInReasonTemporaryExpired:
		refused = errs.New(domain.ErrTemporaryPasswordExpiry, "")
	case domain.SignInReasonAmbiguousEmail:
		action = domain.ActionSignInAmbiguous
	}
	if refused.Code() == domain.ErrSignInFailed.Code {
		if err := uc.d.recordSignInAttempt(ctx, domain.SignInKeyEmail, emailKey, true); err != nil {
			return err
		}
	}
	for _, account := range check.Accounts {
		uc.d.auditSignIn(ctx, account, client, action, refused)
	}
	if len(check.Accounts) == 0 {
		uc.d.Logger.InfoContext(ctx, "console sign-in refused", "email_hash", hex.EncodeToString(emailKey), "reason", string(check.Reason))
	}
	return refused
}

// auditLock tells the tenant of a locked email that it is being tried; an unknown email only goes to the log.
func (uc *SignInWithPassword) auditLock(ctx context.Context, email string, emailKey []byte, client domain.SignInClient) {
	accounts, err := uc.d.SignIn.FindSignInAccounts(ctx, email)
	if err != nil || len(accounts) == 0 {
		uc.d.Logger.InfoContext(ctx, "console sign-in locked", "email_hash", hex.EncodeToString(emailKey))
		return
	}
	for _, account := range accounts {
		uc.d.auditSignIn(ctx, account, client, domain.ActionSignInLocked, errs.New(domain.ErrSignInLocked, ""))
	}
}

type ChangeSignInPasswordInput struct {
	Client      domain.SignInClient
	FlowToken   string
	NewPassword string
}

type ChangeSignInPassword struct{ d Deps }

func NewChangeSignInPassword(d Deps) *ChangeSignInPassword { return &ChangeSignInPassword{d: d} }

// Execute replaces the temporary or expired password, which the flow proved, before the second factor: whoever knew
// the temporary password loses it before enrolling an authenticator (ADR 30 point 1). It holds the tenant, so no reissue
// replaces the password the person chose.
func (uc *ChangeSignInPassword) Execute(ctx context.Context, in ChangeSignInPasswordInput) (step SignInStep, err error) {
	ctx, span := startSpan(ctx, "change_sign_in_password")
	defer func() { endSpan(span, err) }()

	flow, account, err := uc.d.findSignInFlow(ctx, in.FlowToken, domain.SignInStagePasswordChange)
	if err != nil {
		return SignInStep{}, err
	}
	if n := uc.d.Settings.MinPasswordLength; utf8.RuneCountInString(in.NewPassword) < n {
		return SignInStep{}, errs.Newf(domain.ErrPasswordPolicyViolation, "the password must have at least %d characters", n)
	}
	var violation string
	err = uc.d.UoW.RunInTx(uc.d.WithTenant(ctx, account.TenantID), func(ctx context.Context) error {
		if _, err := uc.d.Tenants.LockTenant(ctx, account.TenantID); err != nil {
			return err
		}
		var err error
		violation, err = uc.d.SignIn.ChangeSignInPassword(ctx, account, in.NewPassword)
		return err
	})
	if err == nil && violation != "" {
		err = errs.New(domain.ErrPasswordPolicyViolation, violation)
	}
	if err != nil {
		return SignInStep{}, err
	}
	uc.d.auditSignIn(ctx, account, in.Client, domain.ActionSignInPassword, nil)
	return uc.d.moveToSecondFactor(ctx, flow, in.FlowToken, account, in.Client)
}

type StartMfaSetupInput struct {
	Client    domain.SignInClient
	FlowToken string
	Type      string
}

type StartMfaSetup struct{ d Deps }

func NewStartMfaSetup(d Deps) *StartMfaSetup { return &StartMfaSetup{d: d} }

// Execute draws a TOTP secret and keeps it, sealed, in the flow: the confirmation enrols the server's copy, never one
// the caller sends back. A new call replaces the secret of the previous one.
func (uc *StartMfaSetup) Execute(ctx context.Context, in StartMfaSetupInput) (setup domain.TotpSetup, err error) {
	ctx, span := startSpan(ctx, "start_mfa_setup")
	defer func() { endSpan(span, err) }()

	if in.Type != domain.TotpMethod {
		return domain.TotpSetup{}, errs.Newf(errs.ValidationFailed, "the second factor %s is not offered", in.Type)
	}
	flow, account, err := uc.d.findSignInFlow(ctx, in.FlowToken, domain.SignInStageMFASetup)
	if err != nil {
		return domain.TotpSetup{}, err
	}
	setup, err = uc.d.SignIn.StartTotpSetup(ctx, account)
	if err != nil {
		return domain.TotpSetup{}, err
	}
	flow.PendingSecret = setup.SealedSecret
	if err = uc.d.saveSignInFlow(ctx, flow); err != nil {
		return domain.TotpSetup{}, err
	}
	return setup, nil
}

type ConfirmMfaSetupInput struct {
	Client    domain.SignInClient
	FlowToken string
	Passcode  string
}

type ConfirmMfaSetup struct{ d Deps }

func NewConfirmMfaSetup(d Deps) *ConfirmMfaSetup { return &ConfirmMfaSetup{d: d} }

// Execute enrols the flow's TOTP secret once the passcode proves it and ends the sign-in with the code.
func (uc *ConfirmMfaSetup) Execute(ctx context.Context, in ConfirmMfaSetupInput) (result SignInResult, err error) {
	ctx, span := startSpan(ctx, "confirm_mfa_setup")
	defer func() { endSpan(span, err) }()

	flow, account, err := uc.d.findSignInFlow(ctx, in.FlowToken, domain.SignInStageMFASetup)
	if err == nil && len(flow.PendingSecret) == 0 {
		err = errs.New(errs.ValidationFailed, "start the setup of the second factor first")
	}
	if err == nil {
		err = uc.d.checkCodeAttempt(ctx, in.Client)
	}
	if err != nil {
		return SignInResult{}, err
	}
	codes, err := uc.d.SignIn.ConfirmTotpSetup(ctx, account, flow.PendingSecret, in.Passcode)
	if err != nil {
		return SignInResult{}, uc.d.failSignInMFA(ctx, flow, account, in.Client, err)
	}
	uc.d.auditSignIn(ctx, account, in.Client, domain.ActionSignInMFAEnrolled, nil)
	code, err := uc.d.finishSignIn(ctx, flow, account, in.Client, true)
	if err != nil {
		return SignInResult{}, err
	}
	return SignInResult{Code: code, RecoveryCodes: codes}, nil
}

type VerifySignInMfaInput struct {
	Client       domain.SignInClient
	FlowToken    string
	Passcode     string
	RecoveryCode string
}

type VerifySignInMfa struct{ d Deps }

func NewVerifySignInMfa(d Deps) *VerifySignInMfa { return &VerifySignInMfa{d: d} }

// Execute checks the TOTP passcode or a recovery code, which is then used up, and ends the sign-in with the code.
func (uc *VerifySignInMfa) Execute(ctx context.Context, in VerifySignInMfaInput) (result SignInResult, err error) {
	ctx, span := startSpan(ctx, "verify_sign_in_mfa")
	defer func() { endSpan(span, err) }()

	if (in.Passcode == "") == (in.RecoveryCode == "") {
		return SignInResult{}, errs.New(errs.ValidationFailed, "send either a passcode or a recovery code")
	}
	flow, account, err := uc.d.findSignInFlow(ctx, in.FlowToken, domain.SignInStageMFA)
	if err == nil {
		err = uc.d.checkCodeAttempt(ctx, in.Client)
	}
	if err != nil {
		return SignInResult{}, err
	}
	if err = uc.d.SignIn.VerifySignInMFA(ctx, account, in.Passcode, in.RecoveryCode); err != nil {
		return SignInResult{}, uc.d.failSignInMFA(ctx, flow, account, in.Client, err)
	}
	code, err := uc.d.finishSignIn(ctx, flow, account, in.Client, true)
	if err != nil {
		return SignInResult{}, err
	}
	return SignInResult{Code: code}, nil
}

type PurgeSignIns struct{ d Deps }

func NewPurgeSignIns(d Deps) *PurgeSignIns { return &PurgeSignIns{d: d} }

// Execute deletes the flows that expired and the attempts no window counts any more.
func (uc *PurgeSignIns) Execute(ctx context.Context) error {
	limits, now := uc.d.Settings.SignIn, uc.d.Clock.Now()
	keep := max(limits.IPWindow, limits.EmailWindow, limits.DiscoverWindow, uc.d.Settings.PasswordReset.EmailWindow)
	return uc.d.UoW.RunInTx(uc.d.signInScope(ctx), func(ctx context.Context) error {
		_, err := uc.d.SignIns.DeleteExpiredSignIns(ctx, now, now.Add(-keep))
		return err
	})
}
