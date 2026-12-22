package command

import (
	"context"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type IdentityDomainInput struct {
	Actor  domain.Actor
	Domain string
}

type ClaimIdentityDomain struct{ d Deps }

func NewClaimIdentityDomain(d Deps) *ClaimIdentityDomain { return &ClaimIdentityDomain{d: d} }

// Execute claims the email domain for the tenant, pending until its TXT record is verified. Many tenants may claim the
// same domain: the first to verify it keeps it (ADR 34 point 6).
func (uc *ClaimIdentityDomain) Execute(ctx context.Context, in IdentityDomainInput) (claimed domain.TenantDomain, err error) {
	ctx, span := startSpan(ctx, "claim_identity_domain")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionDomainClaimed, targetType: domain.TargetDomain, targetID: in.Domain}
	claimed, err = uc.buildClaim(ctx, in)
	if claimed.Domain != "" {
		c.targetID = claimed.Domain
	}
	return claimed, uc.d.finish(ctx, c, err, func(ctx context.Context) error { return uc.d.Domains.AddTenantDomain(ctx, claimed) })
}

func (uc *ClaimIdentityDomain) buildClaim(ctx context.Context, in IdentityDomainInput) (domain.TenantDomain, error) {
	tenantID, name, err := prepareDomainChange(ctx, uc.d, in)
	if err != nil {
		return domain.TenantDomain{}, err
	}
	if err = uc.d.domainRules().CheckClaimable(name); err != nil {
		return domain.TenantDomain{Domain: name}, err
	}
	if _, err = uc.d.Domains.FindTenantDomain(ctx, name); err == nil {
		return domain.TenantDomain{Domain: name}, errs.Newf(errs.Conflict, "the tenant already claimed %s", name)
	} else if !errs.HasCode(err, errs.NotFound) {
		return domain.TenantDomain{Domain: name}, err
	}
	token, err := domain.NewDomainToken()
	if err != nil {
		return domain.TenantDomain{Domain: name}, err
	}
	return domain.TenantDomain{TenantID: tenantID, Domain: name, Token: token, Status: domain.DomainPending, CreatedAt: uc.d.Clock.Now()}, nil
}

type VerifyIdentityDomain struct{ d Deps }

func NewVerifyIdentityDomain(d Deps) *VerifyIdentityDomain { return &VerifyIdentityDomain{d: d} }

// Execute reads the domain's TXT record now and, when it has the claim's token, gives the domain to the tenant. A
// domain another tenant verified first answers ErrDomainTaken, audited like any other failure.
func (uc *VerifyIdentityDomain) Execute(ctx context.Context, in IdentityDomainInput) (verified domain.TenantDomain, err error) {
	ctx, span := startSpan(ctx, "verify_identity_domain")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionDomainVerified, targetType: domain.TargetDomain, targetID: in.Domain}
	claimed, err := findDomainForChange(ctx, uc.d, in)
	if claimed.Domain != "" {
		c.targetID = claimed.Domain
	}
	if err == nil {
		err = checkDomainChallenge(ctx, uc.d, claimed)
	}
	verified = claimed.MarkVerified(uc.d.Clock.Now())
	err = uc.d.finish(ctx, c, err, func(ctx context.Context) error { return uc.d.Domains.SaveTenantDomain(ctx, verified) })
	if errs.HasCode(err, domain.ErrDomainTaken) {
		uc.d.recordFailure(ctx, c, err)
	}
	if err != nil {
		return domain.TenantDomain{}, err
	}
	return verified, nil
}

type DeleteIdentityDomain struct{ d Deps }

func NewDeleteIdentityDomain(d Deps) *DeleteIdentityDomain { return &DeleteIdentityDomain{d: d} }

// Execute removes the tenant's claim; a verified domain is free for another tenant to verify.
func (uc *DeleteIdentityDomain) Execute(ctx context.Context, in IdentityDomainInput) (err error) {
	ctx, span := startSpan(ctx, "delete_identity_domain")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionDomainDeleted, targetType: domain.TargetDomain, targetID: in.Domain}
	claimed, err := findDomainForChange(ctx, uc.d, in)
	if claimed.Domain != "" {
		c.targetID = claimed.Domain
	}
	return uc.d.finish(ctx, c, err, func(ctx context.Context) error { return uc.d.Domains.DeleteTenantDomain(ctx, claimed.Domain) })
}

type ReleaseTenantDomainInput struct {
	Actor    domain.Actor
	TenantID ids.UUID
	Domain   string
}

type ReleaseTenantDomain struct{ d Deps }

func NewReleaseTenantDomain(d Deps) *ReleaseTenantDomain { return &ReleaseTenantDomain{d: d} }

// Execute lets the platform's support take a domain from a tenant in a dispute (ADR 34 point 6). The caller is a
// person of the platform tenant whose token proves the second factor; both tenants' audit logs record it.
func (uc *ReleaseTenantDomain) Execute(ctx context.Context, in ReleaseTenantDomainInput) (err error) {
	ctx, span := startSpan(ctx, "release_tenant_domain")
	defer func() { endSpan(span, err) }()

	caller, err := readTenantID(ctx)
	if err != nil {
		return err
	}
	if caller != uc.d.Settings.PlatformTenantID {
		return errs.New(errs.InsufficientScope, "only the platform tenant releases the domains of other tenants")
	}
	c := change{actor: in.Actor, action: domain.ActionDomainReleased, targetType: domain.TargetDomain, targetID: in.Domain}
	name, err := domain.NormalizeDomain(in.Domain)
	if err == nil {
		c.targetID = name
		err = checkReleaser(in.Actor)
	}
	if err != nil {
		return uc.d.finish(ctx, c, err, nil)
	}
	target := uc.d.WithTenant(ctx, in.TenantID)
	claimed, err := uc.d.Domains.FindTenantDomain(target, name)
	own, platform := c, c
	own.details = map[string]any{"released_by_tenant": caller.String()}
	platform.details = map[string]any{"tenant_id": in.TenantID.String()}
	return uc.d.finishInBothTrails(target, own, platform, err, func(ctx context.Context) error {
		return uc.d.Domains.DeleteTenantDomain(ctx, claimed.Domain)
	})
}

// checkReleaser refuses an app, which proves no second factor and has no person behind it.
func checkReleaser(actor domain.Actor) error {
	if actor.Subject == actor.ClientID {
		return errs.New(errs.InsufficientScope, "only a person of the platform tenant releases the domains of other tenants")
	}
	if !actor.MFA {
		return errs.New(domain.ErrMFARequired, "the release needs a token with amr mfa")
	}
	return nil
}

type RecheckIdentityDomains struct{ d Deps }

func NewRecheckIdentityDomains(d Deps) *RecheckIdentityDomains { return &RecheckIdentityDomains{d: d} }

// Execute reads again the TXT record of every verified or lost domain checked longer than RecheckAfter ago. A verified
// domain that fails MaxDomainFailedChecks checks in a row is lost; a lost one whose record is back is verified again.
func (uc *RecheckIdentityDomains) Execute(ctx context.Context) (err error) {
	ctx, span := startSpan(ctx, "recheck_identity_domains")
	defer func() { endSpan(span, err) }()

	platform := uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
	after := ids.Nil
	for {
		tenants, err := uc.d.Tenants.ListProvisionedTenants(platform, after, reconcilePageSize)
		if err != nil {
			return err
		}
		for _, tenant := range tenants {
			if err := uc.recheckTenant(uc.d.WithTenant(ctx, tenant.ID)); err != nil {
				uc.d.Logger.WarnContext(ctx, "domain recheck failed", "tenant_id", tenant.ID.String(), "error", err)
			}
		}
		if len(tenants) < reconcilePageSize {
			return nil
		}
		after = tenants[len(tenants)-1].ID
	}
}

func (uc *RecheckIdentityDomains) recheckTenant(ctx context.Context) error {
	domains, err := uc.d.Domains.ListTenantDomains(ctx)
	if err != nil {
		return err
	}
	now := uc.d.Clock.Now()
	for _, claimed := range domains {
		if claimed.Status == domain.DomainPending || !isDomainCheckDue(claimed, now, uc.d.Settings.DomainRecheckAfter) {
			continue
		}
		if err := uc.recheckDomain(ctx, claimed, now); err != nil {
			uc.d.Logger.WarnContext(ctx, "domain recheck failed", "domain", claimed.Domain, "error", err)
		}
	}
	return nil
}

func (uc *RecheckIdentityDomains) recheckDomain(ctx context.Context, claimed domain.TenantDomain, now time.Time) error {
	actor := domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker)
	if checkDomainChallenge(ctx, uc.d, claimed) == nil {
		verified := claimed.MarkVerified(now)
		if claimed.Status == domain.DomainVerified {
			return uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error { return uc.d.Domains.SaveTenantDomain(ctx, verified) })
		}
		c := change{actor: actor, action: domain.ActionDomainVerified, targetType: domain.TargetDomain, targetID: claimed.Domain}
		return uc.d.finish(ctx, c, nil, func(ctx context.Context) error { return uc.d.Domains.SaveTenantDomain(ctx, verified) })
	}
	failed := claimed.MarkCheckFailed(now)
	if failed.Status == domain.DomainLost && claimed.Status == domain.DomainVerified {
		c := change{
			actor: actor, action: domain.ActionDomainLost, targetType: domain.TargetDomain, targetID: claimed.Domain,
			details: map[string]any{"failed_checks": failed.FailedChecks},
		}
		return uc.d.finish(ctx, c, nil, func(ctx context.Context) error { return uc.d.Domains.SaveTenantDomain(ctx, failed) })
	}
	return uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error { return uc.d.Domains.SaveTenantDomain(ctx, failed) })
}

func isDomainCheckDue(claimed domain.TenantDomain, now time.Time, after time.Duration) bool {
	return claimed.LastCheckedAt == nil || !now.Before(claimed.LastCheckedAt.Add(after))
}

// prepareDomainChange answers the tenant and the normalized domain of a change the second factor protects.
func prepareDomainChange(ctx context.Context, d Deps, in IdentityDomainInput) (ids.UUID, string, error) {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return ids.Nil, "", err
	}
	if err = d.checkStepUp(ctx, tenantID, in.Actor); err != nil {
		return ids.Nil, "", err
	}
	name, err := domain.NormalizeDomain(in.Domain)
	return tenantID, name, err
}

func findDomainForChange(ctx context.Context, d Deps, in IdentityDomainInput) (domain.TenantDomain, error) {
	_, name, err := prepareDomainChange(ctx, d, in)
	if err != nil {
		return domain.TenantDomain{}, err
	}
	claimed, err := d.Domains.FindTenantDomain(ctx, name)
	if err != nil {
		return domain.TenantDomain{Domain: name}, err
	}
	return claimed, nil
}

func checkDomainChallenge(ctx context.Context, d Deps, claimed domain.TenantDomain) error {
	records, err := d.DNS.LookupTXT(ctx, claimed.ChallengeName())
	if err != nil {
		return errs.Newf(domain.ErrDomainUnverified, "the DNS did not answer the TXT record %s: %v", claimed.ChallengeName(), err)
	}
	if !claimed.HasChallenge(records) {
		return errs.Newf(domain.ErrDomainUnverified, "the TXT record %s does not have %s", claimed.ChallengeName(), claimed.ChallengeValue())
	}
	return nil
}

func (d Deps) domainRules() domain.DomainRules {
	public := d.Settings.PublicEmailDomains
	if public == nil {
		public = domain.DefaultPublicEmailDomains
	}
	return domain.DomainRules{PublicEmailDomains: public}
}
