package command

import (
	"context"
	"encoding/hex"
	"unicode/utf8"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// The console's "forgot password" through Kagi's API (ADR 30 phase B): an email asks for a link, which goes through
// the installation's email provider to the one person with the email; the link sets a new password once and ends the
// person's tokens.

type RequestPasswordResetInput struct {
	Client domain.SignInClient
	Email  string
}

type RequestPasswordReset struct{ d Deps }

func NewRequestPasswordReset(d Deps) *RequestPasswordReset { return &RequestPasswordReset{d: d} }

// Execute answers the same for every email, known or not, and sends the link only to an active person of an active
// tenant whose recovery is on, within the links an email gets in a window. Only the browser's IP is told it is
// locked, as in the sign-in.
func (uc *RequestPasswordReset) Execute(ctx context.Context, in RequestPasswordResetInput) (err error) {
	ctx, span := startSpan(ctx, "request_password_reset")
	defer func() { endSpan(span, err) }()

	limits, ipKey := uc.d.Settings.SignIn, domain.HashSignInKey(in.Client.IP)
	if err = uc.d.checkSignInLimit(ctx, domain.SignInKeyIP, ipKey, limits.IPAttempts, limits.IPWindow, false); err != nil {
		return err
	}
	if err = uc.d.recordSignInAttempt(ctx, domain.SignInKeyIP, ipKey, false); err != nil {
		return err
	}
	email := domain.NormalizeEmail(in.Email)
	emailKey := domain.HashSignInKey(email)
	reset := uc.d.Settings.PasswordReset
	err = uc.d.checkSignInLimit(ctx, domain.SignInKeyReset, emailKey, reset.EmailRequests, reset.EmailWindow, false)
	if errs.HasCode(err, domain.ErrSignInLocked) {
		uc.skip(ctx, emailKey, "too many links asked")
		return nil
	}
	if err != nil {
		return err
	}
	if err = uc.d.recordSignInAttempt(ctx, domain.SignInKeyReset, emailKey, false); err != nil {
		return err
	}
	account, reason, err := uc.findAccount(ctx, email)
	if err != nil || reason != "" {
		uc.skip(ctx, emailKey, reason)
		return err
	}
	return uc.sendLink(ctx, account, in.Client)
}

// findAccount answers the person a link may go to, or why none goes.
func (uc *RequestPasswordReset) findAccount(ctx context.Context, email string) (domain.SignInAccount, string, error) {
	sends, err := uc.d.Mailer.HasProvider(ctx)
	if err != nil || !sends {
		return domain.SignInAccount{}, "the installation has no email provider", err
	}
	accounts, err := uc.d.SignIn.FindSignInAccounts(ctx, email)
	switch {
	case err != nil:
		return domain.SignInAccount{}, "", err
	case len(accounts) == 0:
		return domain.SignInAccount{}, string(domain.SignInReasonUnknownEmail), nil
	case len(accounts) > 1:
		return domain.SignInAccount{}, string(domain.SignInReasonAmbiguousEmail), nil
	case accounts[0].Disabled:
		return domain.SignInAccount{}, string(domain.SignInReasonDisabled), nil
	}
	reason, err := uc.checkTenant(ctx, accounts[0])
	if err != nil || reason != "" {
		return domain.SignInAccount{}, reason, err
	}
	return accounts[0], "", nil
}

// checkTenant answers why the tenant of the person sends no link, empty when it does.
func (uc *RequestPasswordReset) checkTenant(ctx context.Context, account domain.SignInAccount) (string, error) {
	tenant, err := uc.d.Tenants.GetTenant(uc.d.signInScope(ctx), account.TenantID)
	if errs.HasCode(err, errs.NotFound) || (err == nil && !tenant.IsUsable()) {
		return "the tenant is unavailable", nil
	}
	if err != nil {
		return "", err
	}
	recovery, err := uc.d.Directory.FindPasswordRecovery(ctx, account.TenantID)
	if err != nil || !recovery.Enabled {
		return "the tenant's recovery is off", err
	}
	required, err := uc.d.readSSORequired(ctx, account.TenantID)
	if err != nil {
		return "", err
	}
	if required && !account.BreakGlass {
		uc.d.auditSignIn(ctx, account, domain.SignInClient{}, domain.ActionPasswordResetSkip, nil)
		return "the tenant requires SSO", nil
	}
	return "", nil
}

func (uc *RequestPasswordReset) sendLink(ctx context.Context, account domain.SignInAccount, client domain.SignInClient) error {
	token, err := generateFlowToken()
	if err != nil {
		return err
	}
	settings := uc.d.Settings.PasswordReset
	link := domain.PasswordReset{
		TokenHash: domain.HashSignInKey(token), TenantID: account.TenantID, UserID: account.UserID, ClientIP: client.IP,
		ExpiresAt: uc.d.Clock.Now().Add(settings.TTL),
	}
	err = uc.d.UoW.RunInTx(uc.d.signInScope(ctx), func(ctx context.Context) error { return uc.d.SignIns.SavePasswordReset(ctx, link) })
	if err != nil {
		return err
	}
	message := domain.BuildPasswordResetEmail(account.Email, settings.BuildLink(token), settings.TTL)
	if err = uc.d.Mailer.SendInBackground(ctx, message); err != nil {
		uc.d.auditSignIn(ctx, account, client, domain.ActionPasswordResetAsked, errs.Wrap(domain.ErrMessagingDelivery, err, "the reset link was not sent"))
		return nil
	}
	uc.d.auditSignIn(ctx, account, client, domain.ActionPasswordResetAsked, nil)
	return nil
}

func (uc *RequestPasswordReset) skip(ctx context.Context, emailKey []byte, reason string) {
	uc.d.Logger.InfoContext(ctx, "no password reset link sent", "email_hash", hex.EncodeToString(emailKey), "reason", reason)
}

type ConfirmPasswordResetInput struct {
	Client      domain.SignInClient
	Token       string
	NewPassword string
}

type ConfirmPasswordReset struct{ d Deps }

func NewConfirmPasswordReset(d Deps) *ConfirmPasswordReset { return &ConfirmPasswordReset{d: d} }

// Execute sets the new password of the link's person and then uses the link up, in one transaction that holds the
// link: a password the policy refuses keeps the link for another try, and a second call waits and finds it used. The person's tokens end, every product refuses the ones issued before, and
// the email's failed sign-ins are forgotten.
func (uc *ConfirmPasswordReset) Execute(ctx context.Context, in ConfirmPasswordResetInput) (err error) {
	ctx, span := startSpan(ctx, "confirm_password_reset")
	defer func() { endSpan(span, err) }()

	if err = uc.d.checkCodeAttempt(ctx, in.Client); err != nil {
		return err
	}
	if n := uc.d.Settings.MinPasswordLength; utf8.RuneCountInString(in.NewPassword) < n {
		return errs.Newf(domain.ErrPasswordPolicyViolation, "the password must have at least %d characters", n)
	}
	var account domain.SignInAccount
	err = uc.d.UoW.RunInTx(uc.d.signInScope(ctx), func(ctx context.Context) error {
		account, err = uc.resetPassword(ctx, in)
		return err
	})
	if err != nil {
		return err
	}
	if account.Email != "" {
		emailKey := domain.HashSignInKey(domain.NormalizeEmail(account.Email))
		err = uc.d.UoW.RunInTx(uc.d.signInScope(ctx), func(ctx context.Context) error {
			return uc.d.SignIns.ClearSignInFailures(ctx, domain.SignInKeyEmail, emailKey)
		})
		if err != nil {
			return err
		}
	}
	c := change{
		actor:  domain.Actor{Subject: account.UserID.String(), ClientID: domain.ConsoleClientID, Caller: auth.CallerPerson, Channel: domain.ChannelAPI, IP: in.Client.IP},
		action: domain.ActionPasswordReset, targetType: domain.TargetUser, targetID: account.UserID.String(),
	}
	return uc.d.finish(uc.d.WithTenant(ctx, account.TenantID), c, nil, func(ctx context.Context) error {
		return uc.d.recordRevocation(ctx, account.TenantID, account.UserID.String(), "")
	})
}

func (uc *ConfirmPasswordReset) resetPassword(ctx context.Context, in ConfirmPasswordResetInput) (domain.SignInAccount, error) {
	expired := errs.New(domain.ErrResetLinkExpired, "")
	link, err := uc.d.SignIns.FindPasswordReset(ctx, domain.HashSignInKey(in.Token), uc.d.Clock.Now())
	if errs.HasCode(err, errs.NotFound) {
		return domain.SignInAccount{}, expired
	}
	if err != nil {
		return domain.SignInAccount{}, err
	}
	account, err := uc.d.SignIn.FindSignInAccount(ctx, link.TenantID, link.UserID)
	if errs.HasCode(err, errs.NotFound) || (err == nil && account.Disabled) {
		return domain.SignInAccount{}, expired
	}
	if err != nil {
		return domain.SignInAccount{}, err
	}
	required, err := uc.d.readSSORequired(ctx, account.TenantID)
	if err != nil {
		return domain.SignInAccount{}, err
	}
	if required && !account.BreakGlass {
		return domain.SignInAccount{}, expired
	}
	violation, err := uc.d.SignIn.ResetSignInPassword(ctx, account, in.NewPassword)
	if err == nil && violation != "" {
		err = errs.New(domain.ErrPasswordPolicyViolation, violation)
	}
	if err != nil {
		return domain.SignInAccount{}, err
	}
	return account, uc.d.SignIns.DeletePasswordReset(ctx, link.TokenHash)
}
