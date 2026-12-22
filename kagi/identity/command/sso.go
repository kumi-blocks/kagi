package command

import (
	"context"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// The console's sign-in through the tenant's identity provider (ADR 34 phase C1). Kagi serves no page: the provider
// sends the browser back to the console's BFF, which brings the state and the code to the finish. Only people who
// already exist sign in; the first sign-in links the provider's subject by a verified email, the next ones find the
// person by the subject alone.

// SignInProvider is the tenant's provider the console shows on its button.
type SignInProvider struct {
	Name        string
	DisplayName string
}

// ssoTarget is the tenant of an email's verified domain and the provider attached to its console.
type ssoTarget struct {
	tenantID ids.UUID
	domain   string
	provider domain.IdentityProvider
}

// findSSO answers the provider of the email's verified domain; ok is false for an email of a domain no tenant
// verified or of a tenant whose console has no provider. It never looks at the person.
func (d Deps) findSSO(ctx context.Context, email string) (ssoTarget, bool, error) {
	if d.Domains == nil || d.SSO == nil {
		return ssoTarget{}, false, nil
	}
	name := domain.ReadEmailDomain(domain.NormalizeEmail(email))
	if name == "" {
		return ssoTarget{}, false, nil
	}
	tenantID, err := d.Domains.FindVerifiedDomainTenant(d.signInScope(ctx), name)
	if errs.HasCode(err, errs.NotFound) {
		return ssoTarget{}, false, nil
	}
	if err != nil {
		return ssoTarget{}, false, err
	}
	provider, ok, err := d.findConsoleProvider(ctx, tenantID)
	if err != nil || !ok {
		return ssoTarget{}, false, err
	}
	return ssoTarget{tenantID: tenantID, domain: name, provider: provider}, true, nil
}

// findConsoleProvider answers the first provider attached to the tenant's console: the console offers one.
func (d Deps) findConsoleProvider(ctx context.Context, tenantID ids.UUID) (domain.IdentityProvider, bool, error) {
	console, err := d.Directory.FindApp(ctx, tenantID, domain.ConsoleAppID)
	if errs.HasCode(err, errs.NotFound) {
		return domain.IdentityProvider{}, false, nil
	}
	if err != nil {
		return domain.IdentityProvider{}, false, err
	}
	for _, name := range console.Providers {
		provider, err := d.Directory.FindIdentityProvider(ctx, tenantID, name)
		if errs.HasCode(err, errs.NotFound) {
			continue
		}
		return provider, err == nil, err
	}
	return domain.IdentityProvider{}, false, nil
}

type StartSsoSignInInput struct {
	Client        domain.SignInClient
	Email         string
	CodeChallenge string
	Nonce         string
	DPoPJkt       string
	StepUp        bool
}

// SSOStart is where the browser goes and what the console keeps to bring it back: the flow token and the state.
type SSOStart struct {
	AuthorizeURL string
	FlowToken    string
	State        string
}

type StartSsoSignIn struct{ d Deps }

func NewStartSsoSignIn(d Deps) *StartSsoSignIn { return &StartSsoSignIn{d: d} }

// Execute opens a flow at sso for the provider of the email's verified domain, which Kagi finds again and never takes
// from the caller, and answers the authorization request with Kagi's state, nonce and PKCE challenge. It counts in the
// discover limit of the browser's IP; a domain without SSO answers sso_unavailable, the same for every email.
func (uc *StartSsoSignIn) Execute(ctx context.Context, in StartSsoSignInInput) (start SSOStart, err error) {
	ctx, span := startSpan(ctx, "start_sso_sign_in")
	defer func() { endSpan(span, err) }()

	limits, key := uc.d.Settings.SignIn, domain.HashSignInKey(in.Client.IP)
	if err = uc.d.checkSignInLimit(ctx, domain.SignInKeyDiscover, key, limits.DiscoverAttempts, limits.DiscoverWindow, false); err != nil {
		return SSOStart{}, err
	}
	if err = uc.d.recordSignInAttempt(ctx, domain.SignInKeyDiscover, key, false); err != nil {
		return SSOStart{}, err
	}
	target, ok, err := uc.d.findSSO(ctx, in.Email)
	if err == nil && !ok {
		err = errs.New(domain.ErrSSOUnavailable, "")
	}
	if err != nil {
		return SSOStart{}, err
	}
	request, err := uc.d.SSO.StartSSO(ctx, target.provider, domain.NormalizeEmail(in.Email))
	if err != nil {
		return SSOStart{}, err
	}
	token, err := generateFlowToken()
	if err != nil {
		return SSOStart{}, err
	}
	flow := domain.SignInFlow{
		IDHash: domain.HashSignInKey(token), Stage: domain.SignInStageSSO, TenantID: target.tenantID, FirstFactor: domain.FirstFactorFederated,
		CodeChallenge: in.CodeChallenge, Nonce: in.Nonce, DPoPJkt: in.DPoPJkt, StepUp: in.StepUp,
		ClientIP: in.Client.IP, ExpiresAt: uc.d.Clock.Now().Add(limits.FlowTTL), ProviderName: target.provider.Name, SSODomain: target.domain,
		IdPStateHash: domain.HashSignInKey(request.State), IdPNonce: request.Nonce, IdPVerifier: request.SealedVerifier,
	}
	if err = uc.d.saveSignInFlow(ctx, flow); err != nil {
		return SSOStart{}, err
	}
	return SSOStart{AuthorizeURL: request.AuthorizeURL, FlowToken: token, State: request.State}, nil
}

type FinishSsoSignInInput struct {
	Client    domain.SignInClient
	FlowToken string
	State     string
	Code      string
	// Error is the provider's error= on the way back, recorded for the audit.
	Error string
}

type FinishSsoSignIn struct{ d Deps }

func NewFinishSsoSignIn(d Deps) *FinishSsoSignIn { return &FinishSsoSignIn{d: d} }

// Execute takes the flow's state once, redeems the code at the provider, checks the id token and finds the person;
// then the tenant, the allowlist with the finish's IP and the second factor when it is required, as the password does
// (ADR 34 points 1, 5 and 8). Every refusal of the provider or of the person answers sign_in_failed and goes to
// the tenant's audit with its reason; a failed finish counts against the browser's IP.
func (uc *FinishSsoSignIn) Execute(ctx context.Context, in FinishSsoSignInInput) (step SignInStep, err error) {
	ctx, span := startSpan(ctx, "finish_sso_sign_in")
	defer func() { endSpan(span, err) }()

	limits, ipKey := uc.d.Settings.SignIn, domain.HashSignInKey(in.Client.IP)
	if err = uc.d.checkSignInLimit(ctx, domain.SignInKeyIP, ipKey, limits.IPAttempts, limits.IPWindow, false); err != nil {
		return SignInStep{}, err
	}
	var flow domain.SignInFlow
	err = uc.d.UoW.RunInTx(uc.d.signInScope(ctx), func(ctx context.Context) error {
		var err error
		flow, err = uc.d.SignIns.ConsumeSignInState(ctx, domain.HashSignInKey(in.FlowToken), domain.HashSignInKey(in.State), uc.d.Clock.Now())
		return err
	})
	if errs.HasCode(err, errs.NotFound) {
		uc.d.Logger.InfoContext(ctx, "console sso finish refused: no flow with the state")
		return SignInStep{}, uc.countFailure(ctx, ipKey, errs.New(domain.ErrFlowExpired, ""))
	}
	if err != nil {
		return SignInStep{}, err
	}
	account, err := uc.signInPerson(ctx, flow, in)
	if err != nil {
		uc.dropFlow(ctx, flow)
		return SignInStep{}, uc.countFailure(ctx, ipKey, err)
	}
	flow.UserID = account.UserID
	return uc.d.moveToSecondFactor(ctx, flow, in.FlowToken, account, in.Client)
}

func (uc *FinishSsoSignIn) signInPerson(ctx context.Context, flow domain.SignInFlow, in FinishSsoSignInInput) (domain.SignInAccount, error) {
	if in.Error != "" || in.Code == "" {
		return domain.SignInAccount{}, uc.refuse(ctx, flow, domain.SignInAccount{}, in.Client, domain.SSOReasonIdPError, nil)
	}
	provider, err := uc.d.Directory.FindIdentityProvider(ctx, flow.TenantID, flow.ProviderName)
	if errs.HasCode(err, errs.NotFound) {
		return domain.SignInAccount{}, uc.refuse(ctx, flow, domain.SignInAccount{}, in.Client, domain.SSOReasonIdPError, nil)
	}
	if err != nil {
		return domain.SignInAccount{}, err
	}
	claims, err := uc.d.SSO.FinishSSO(ctx, domain.SSOExchange{
		Provider: provider, Domain: flow.SSODomain, Nonce: flow.IdPNonce, SealedVerifier: flow.IdPVerifier, Code: in.Code,
	})
	if errs.HasCode(err, domain.ErrIdPTokenInvalid) {
		uc.d.Logger.InfoContext(ctx, "console sso refused by the provider's checks", "provider", provider.Name, "error", err)
		return domain.SignInAccount{}, uc.refuse(ctx, flow, domain.SignInAccount{}, in.Client, domain.SSOReasonIdPTokenInvalid, nil)
	}
	if err != nil {
		return domain.SignInAccount{}, err
	}
	account, reason, err := uc.findPerson(ctx, flow, provider, claims, in.Client)
	if err != nil {
		return domain.SignInAccount{}, err
	}
	if reason != domain.SSOReasonNone {
		return domain.SignInAccount{}, uc.refuse(ctx, flow, account, in.Client, reason, nil)
	}
	err = uc.d.checkTenant(ctx, account)
	if err == nil {
		err = uc.d.checkAllowlist(ctx, account, in.Client)
	}
	if err != nil {
		return domain.SignInAccount{}, uc.refuse(ctx, flow, account, in.Client, domain.SSOReason(readErrorName(err)), err)
	}
	return account, nil
}

// findPerson finds the person of the provider's subject or, without a link, of the verified email, only in the
// provider's tenant, and links the subject. The email of a linked person that changed at the provider only goes to
// the audit: Kagi never changes the person's email by itself.
func (uc *FinishSsoSignIn) findPerson(ctx context.Context, flow domain.SignInFlow, provider domain.IdentityProvider, claims domain.FederatedClaims, client domain.SignInClient) (domain.SignInAccount, domain.SSOReason, error) {
	scope := uc.d.WithTenant(ctx, flow.TenantID)
	now := uc.d.Clock.Now()
	link, err := uc.d.FederatedIdentities.FindFederatedIdentity(scope, claims.Issuer, claims.Subject)
	if err == nil {
		return uc.signInLinked(ctx, link, claims, client, now)
	}
	if !errs.HasCode(err, errs.NotFound) {
		return domain.SignInAccount{}, domain.SSOReasonNone, err
	}
	verified, err := uc.listVerifiedDomains(scope)
	if err != nil {
		return domain.SignInAccount{}, domain.SSOReasonNone, err
	}
	email, reason := domain.CheckFirstLink(provider.Type, claims, verified)
	if reason != domain.SSOReasonNone {
		return domain.SignInAccount{}, reason, nil
	}
	account, reason, err := uc.findInvitedPerson(ctx, flow.TenantID, email)
	if err != nil || reason != domain.SSOReasonNone {
		return account, reason, err
	}
	link = domain.FederatedIdentity{
		TenantID: flow.TenantID, UserID: account.UserID, ProviderName: provider.Name, Issuer: claims.Issuer, Subject: claims.Subject,
		EmailAtLink: email, LastEmail: email, LinkedAt: now, LastSeenAt: now,
	}
	c := change{
		actor:  domain.Actor{Subject: account.UserID.String(), ClientID: domain.ConsoleClientID, Caller: auth.CallerPerson, Channel: domain.ChannelAPI, IP: client.IP},
		action: domain.ActionUserSSOLinked, targetType: domain.TargetUser, targetID: account.UserID.String(),
		details: map[string]any{"provider": provider.Name, "issuer": claims.Issuer},
	}
	err = uc.d.finish(scope, c, nil, func(ctx context.Context) error { return uc.d.FederatedIdentities.AddFederatedIdentity(ctx, link) })
	if errs.HasCode(err, errs.Conflict) {
		return account, domain.SSOReasonLinkConflict, nil
	}
	return account, domain.SSOReasonNone, err
}

func (uc *FinishSsoSignIn) signInLinked(ctx context.Context, link domain.FederatedIdentity, claims domain.FederatedClaims, client domain.SignInClient, now time.Time) (domain.SignInAccount, domain.SSOReason, error) {
	account, err := uc.d.SignIn.FindSignInAccount(ctx, link.TenantID, link.UserID)
	if errs.HasCode(err, errs.NotFound) {
		return domain.SignInAccount{}, domain.SSOReasonNoPerson, nil
	}
	if err != nil {
		return domain.SignInAccount{}, domain.SSOReasonNone, err
	}
	if account.Disabled {
		return account, domain.SSOReasonDisabled, nil
	}
	scope := uc.d.WithTenant(ctx, link.TenantID)
	email := domain.NormalizeEmail(claims.Email)
	seen := link
	seen.LastSeenAt = now
	if email == "" || email == link.LastEmail {
		err = uc.d.UoW.RunInTx(scope, func(ctx context.Context) error { return uc.d.FederatedIdentities.SaveFederatedIdentitySeen(ctx, seen) })
		return account, domain.SSOReasonNone, err
	}
	seen.LastEmail = email
	c := change{
		actor:  domain.Actor{Subject: account.UserID.String(), ClientID: domain.ConsoleClientID, Caller: auth.CallerPerson, Channel: domain.ChannelAPI, IP: client.IP},
		action: domain.ActionUserSSOEmail, targetType: domain.TargetUser, targetID: account.UserID.String(),
		details: map[string]any{"provider": link.ProviderName},
	}
	err = uc.d.finish(scope, c, nil, func(ctx context.Context) error { return uc.d.FederatedIdentities.SaveFederatedIdentitySeen(ctx, seen) })
	return account, domain.SSOReasonNone, err
}

// findInvitedPerson answers the active person of the tenant with the email: nobody is created at the first sign-in
// (ADR 34, answer 1), and a person of another tenant is never looked for.
func (uc *FinishSsoSignIn) findInvitedPerson(ctx context.Context, tenantID ids.UUID, email string) (domain.SignInAccount, domain.SSOReason, error) {
	accounts, err := uc.d.SignIn.FindSignInAccounts(ctx, email)
	if err != nil {
		return domain.SignInAccount{}, domain.SSOReasonNone, err
	}
	for _, account := range accounts {
		if account.TenantID != tenantID {
			continue
		}
		if account.Disabled {
			return account, domain.SSOReasonDisabled, nil
		}
		return account, domain.SSOReasonNone, nil
	}
	return domain.SignInAccount{}, domain.SSOReasonNoPerson, nil
}

func (uc *FinishSsoSignIn) listVerifiedDomains(ctx context.Context) ([]string, error) {
	domains, err := uc.d.Domains.ListTenantDomains(ctx)
	if err != nil {
		return nil, err
	}
	verified := make([]string, 0, len(domains))
	for _, d := range domains {
		if d.Status == domain.DomainVerified {
			verified = append(verified, d.Domain)
		}
	}
	return verified, nil
}

// refuse audits the refusal in the provider's tenant with its reason and answers sign_in_failed, or cause when the
// refusal is one the console tells, as the IP allowlist and an unavailable tenant.
func (uc *FinishSsoSignIn) refuse(ctx context.Context, flow domain.SignInFlow, account domain.SignInAccount, client domain.SignInClient, reason domain.SSOReason, cause error) error {
	refused := cause
	if refused == nil {
		refused = errs.New(domain.ErrSignInFailed, "")
	}
	details := map[string]any{"provider": flow.ProviderName, "reason": string(reason)}
	if !account.UserID.IsNil() {
		uc.d.auditSignInWith(ctx, account, client, domain.ActionSignInFailed, refused, details)
		return refused
	}
	c := change{
		actor:  domain.Actor{Subject: domain.ConsoleClientID, ClientID: domain.ConsoleClientID, Channel: domain.ChannelAPI, IP: client.IP},
		action: domain.ActionSignInFailed, targetType: domain.TargetIdentityProvider, targetID: flow.ProviderName, details: details,
	}
	uc.d.recordFailure(uc.d.WithTenant(ctx, flow.TenantID), c, refused)
	return refused
}

func (uc *FinishSsoSignIn) dropFlow(ctx context.Context, flow domain.SignInFlow) {
	err := uc.d.UoW.RunInTx(uc.d.signInScope(ctx), func(ctx context.Context) error { return uc.d.SignIns.DeleteSignInFlow(ctx, flow.IDHash) })
	if err != nil && !errs.HasCode(err, errs.NotFound) {
		uc.d.Logger.WarnContext(ctx, "sign-in flow not deleted", "error", err)
	}
}

func (uc *FinishSsoSignIn) countFailure(ctx context.Context, ipKey []byte, cause error) error {
	if err := uc.d.recordSignInAttempt(ctx, domain.SignInKeyIP, ipKey, true); err != nil {
		return err
	}
	return cause
}

// readErrorName answers the name of a Kagi error, as ip_not_allowed, for the audit's reason.
func readErrorName(err error) string {
	if e, ok := errs.As(err); ok {
		return e.Definition().Name
	}
	return "internal"
}
