package command_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

var otherTenantID = ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x03}

func claimDomain(t *testing.T, env identitytest.Env, ctx context.Context, name string) domain.TenantDomain {
	t.Helper()
	claimed, err := command.NewClaimIdentityDomain(env.Deps).Execute(ctx, command.IdentityDomainInput{Actor: admin, Domain: name})
	if err != nil {
		t.Fatal(err)
	}
	return claimed
}

func checkLastAudit(t *testing.T, env identitytest.Env, tenantID ids.UUID, action string, result domain.Result, code string) domain.AuditEntry {
	t.Helper()
	last := env.Store.Audit[len(env.Store.Audit)-1]
	if last.TenantID != tenantID || last.Action != action || last.Result != result || last.ErrorCode != code || last.TargetType != domain.TargetDomain {
		t.Fatalf("audit = %+v", last)
	}
	return last
}

// TestADomainIsClaimedAndVerifiedThroughItsTXTRecord follows ADR 34 point 6: the claim answers the TXT record to
// publish, the verification reads it, and only the record with the claim's token verifies it.
func TestADomainIsClaimedAndVerifiedThroughItsTXTRecord(t *testing.T) {
	env := newEnv()
	claimed := claimDomain(t, env, tenantCtx(), "  Acme.COM. ")
	if claimed.Domain != "acme.com" || claimed.Status != domain.DomainPending || len(claimed.Token) != 32 ||
		claimed.ChallengeName() != "_kumi-challenge.acme.com" || claimed.ChallengeValue() != "kumi-verify="+claimed.Token {
		t.Fatalf("claimed = %+v", claimed)
	}
	checkLastAudit(t, env, identitytest.TenantID, domain.ActionDomainClaimed, domain.ResultSuccess, "")

	verify := command.NewVerifyIdentityDomain(env.Deps)
	in := command.IdentityDomainInput{Actor: admin, Domain: "acme.com"}
	env.DNS.SetTXT(claimed.ChallengeName(), "kumi-verify=someone-else")
	if _, err := verify.Execute(tenantCtx(), in); !errs.HasCode(err, domain.ErrDomainUnverified) {
		t.Fatalf("another token = %v", err)
	}
	checkLastAudit(t, env, identitytest.TenantID, domain.ActionDomainVerified, domain.ResultFailure, string(domain.ErrDomainUnverified.Code))

	env.DNS.Err = errors.New("servfail")
	if _, err := verify.Execute(tenantCtx(), in); !errs.HasCode(err, domain.ErrDomainUnverified) {
		t.Fatalf("a DNS failure = %v", err)
	}
	env.DNS.Err = nil

	env.DNS.SetTXT(claimed.ChallengeName(), "v=spf1 -all", " "+claimed.ChallengeValue()+" ")
	verified, err := verify.Execute(tenantCtx(), in)
	if err != nil || verified.Status != domain.DomainVerified || verified.VerifiedAt == nil || !verified.VerifiedAt.Equal(identitytest.Start) {
		t.Fatalf("verified = %+v, %v", verified, err)
	}
	checkLastAudit(t, env, identitytest.TenantID, domain.ActionDomainVerified, domain.ResultSuccess, "")
	if stored, _ := env.Store.FindTenantDomain(tenantCtx(), "acme.com"); stored.Status != domain.DomainVerified || stored.Token != claimed.Token {
		t.Fatalf("stored = %+v", stored)
	}
}

func TestAClaimRefusesPublicDomainsSuffixesAndRepeats(t *testing.T) {
	env := newEnv()
	claim := command.NewClaimIdentityDomain(env.Deps)
	for _, name := range []string{"gmail.com", "Outlook.com", "com.br", "co.uk", "github.io"} {
		if _, err := claim.Execute(tenantCtx(), command.IdentityDomainInput{Actor: admin, Domain: name}); !errs.HasCode(err, domain.ErrDomainRefused) {
			t.Fatalf("%s = %v", name, err)
		}
	}
	checkLastAudit(t, env, identitytest.TenantID, domain.ActionDomainClaimed, domain.ResultFailure, string(domain.ErrDomainRefused.Code))
	for _, name := range []string{"", "localhost", "acme..com", "-acme.com", "a b.com"} {
		if _, err := claim.Execute(tenantCtx(), command.IdentityDomainInput{Actor: admin, Domain: name}); !errs.HasCode(err, errs.ValidationFailed) {
			t.Fatalf("%q = %v", name, err)
		}
	}
	claimDomain(t, env, tenantCtx(), "acme.com")
	if _, err := claim.Execute(tenantCtx(), command.IdentityDomainInput{Actor: admin, Domain: "ACME.com"}); !errs.HasCode(err, errs.Conflict) {
		t.Fatalf("claimed twice = %v", err)
	}
	if international := claimDomain(t, env, tenantCtx(), "Açaí.com.br"); international.Domain != "xn--aa-4iaz.com.br" {
		t.Fatalf("international = %+v", international)
	}
	if sub := claimDomain(t, env, tenantCtx(), "br.acme.com"); sub.Domain != "br.acme.com" {
		t.Fatalf("subdomain = %+v", sub)
	}
}

func TestADomainChangeNeedsTheSecondFactor(t *testing.T) {
	env := newEnv()
	in := command.IdentityDomainInput{Actor: withoutMFA(admin), Domain: "acme.com"}
	if _, err := command.NewClaimIdentityDomain(env.Deps).Execute(tenantCtx(), in); !errs.HasCode(err, domain.ErrMFARequired) {
		t.Fatalf("claim without mfa = %v", err)
	}
	claimDomain(t, env, tenantCtx(), "acme.com")
	if _, err := command.NewVerifyIdentityDomain(env.Deps).Execute(tenantCtx(), in); !errs.HasCode(err, domain.ErrMFARequired) {
		t.Fatalf("verify without mfa = %v", err)
	}
	if err := command.NewDeleteIdentityDomain(env.Deps).Execute(tenantCtx(), in); !errs.HasCode(err, domain.ErrMFARequired) {
		t.Fatalf("delete without mfa = %v", err)
	}
	env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
	if err := command.NewDeleteIdentityDomain(env.Deps).Execute(tenantCtx(), in); err != nil {
		t.Fatalf("delete with mfa optional = %v", err)
	}
	checkLastAudit(t, env, identitytest.TenantID, domain.ActionDomainDeleted, domain.ResultSuccess, "")
	if _, err := env.Store.FindTenantDomain(tenantCtx(), "acme.com"); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("after the delete = %v", err)
	}
}

// TestTheFirstTenantToVerifyADomainKeepsIt: two tenants claim it; the second verification answers domain_taken,
// audited, until the first lets it go.
func TestTheFirstTenantToVerifyADomainKeepsIt(t *testing.T) {
	env := newEnv()
	other := identitytest.WithTenant(context.Background(), otherTenantID)
	env.Directory.MFAPolicies[otherTenantID] = domain.MFAPolicyOptional
	first, second := claimDomain(t, env, tenantCtx(), "acme.com"), claimDomain(t, env, other, "acme.com")
	if first.Token == second.Token {
		t.Fatal("two claims share a token")
	}
	env.DNS.SetTXT(first.ChallengeName(), first.ChallengeValue(), second.ChallengeValue())
	verify := command.NewVerifyIdentityDomain(env.Deps)
	if _, err := verify.Execute(tenantCtx(), command.IdentityDomainInput{Actor: admin, Domain: "acme.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := verify.Execute(other, command.IdentityDomainInput{Actor: admin, Domain: "acme.com"}); !errs.HasCode(err, domain.ErrDomainTaken) {
		t.Fatalf("second verification = %v", err)
	}
	checkLastAudit(t, env, otherTenantID, domain.ActionDomainVerified, domain.ResultFailure, string(domain.ErrDomainTaken.Code))

	if err := command.NewDeleteIdentityDomain(env.Deps).Execute(tenantCtx(), command.IdentityDomainInput{Actor: admin, Domain: "acme.com"}); err != nil {
		t.Fatal(err)
	}
	if got, err := verify.Execute(other, command.IdentityDomainInput{Actor: admin, Domain: "acme.com"}); err != nil || got.Status != domain.DomainVerified {
		t.Fatalf("after the first let it go = %+v, %v", got, err)
	}
}

func TestThePlatformReleasesATenantsDomain(t *testing.T) {
	env := newEnv()
	claimDomain(t, env, tenantCtx(), "acme.com")
	release := command.NewReleaseTenantDomain(env.Deps)
	in := command.ReleaseTenantDomainInput{Actor: operator, TenantID: identitytest.TenantID, Domain: "acme.com"}
	if err := release.Execute(tenantCtx(), in); !errs.HasCode(err, errs.InsufficientScope) {
		t.Fatalf("from the tenant = %v", err)
	}
	if err := release.Execute(platformCtx(), command.ReleaseTenantDomainInput{Actor: withoutMFA(operator), TenantID: identitytest.TenantID, Domain: "acme.com"}); !errs.HasCode(err, domain.ErrMFARequired) {
		t.Fatalf("without mfa = %v", err)
	}
	checkLastAudit(t, env, identitytest.PlatformID, domain.ActionDomainReleased, domain.ResultFailure, string(domain.ErrMFARequired.Code))
	platformAdmin := kanri
	platformAdmin.Subject = identitytest.PlatformID.String() + "." + domain.AdminAppID
	platformAdmin.ClientID = platformAdmin.Subject
	for name, app := range map[string]domain.Actor{"the Kanri's app": kanri, "the platform's admin app": platformAdmin} {
		if err := release.Execute(platformCtx(), command.ReleaseTenantDomainInput{Actor: app, TenantID: identitytest.TenantID, Domain: "acme.com"}); !errs.HasCode(err, errs.InsufficientScope) {
			t.Fatalf("%s = %v", name, err)
		}
		if last := checkLastAudit(t, env, identitytest.PlatformID, domain.ActionDomainReleased, domain.ResultFailure, string(errs.InsufficientScope.Code)); last.Actor != app {
			t.Fatalf("%s: audit = %+v", name, last)
		}
	}
	if _, err := env.Store.FindTenantDomain(tenantCtx(), "acme.com"); err != nil {
		t.Fatalf("after the refusals = %v", err)
	}
	audits := len(env.Store.Audit)
	if err := release.Execute(platformCtx(), in); err != nil {
		t.Fatal(err)
	}
	if _, err := env.Store.FindTenantDomain(tenantCtx(), "acme.com"); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("after the release = %v", err)
	}
	released := env.Store.Audit[audits:]
	if len(released) != 2 || released[0].TenantID != identitytest.TenantID || released[1].TenantID != identitytest.PlatformID ||
		released[0].Action != domain.ActionDomainReleased || released[1].Action != domain.ActionDomainReleased ||
		released[1].Details["tenant_id"] != identitytest.TenantID.String() || released[0].TargetID != "acme.com" {
		t.Fatalf("audit = %+v", released)
	}
	if err := release.Execute(platformCtx(), in); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("released twice = %v", err)
	}
	refused := env.Store.Audit[audits+2:]
	if len(refused) != 2 || refused[0].TenantID != identitytest.TenantID || refused[1].TenantID != identitytest.PlatformID ||
		refused[0].Result != domain.ResultFailure || refused[1].Result != domain.ResultFailure {
		t.Fatalf("audit of the refusal = %+v", refused)
	}
}

// TestAVerifiedDomainIsLostAfterThreeFailedChecks follows ADR 34: the daily check counts the failures in a row, the
// third loses the domain, and the record back verifies it again.
func TestAVerifiedDomainIsLostAfterThreeFailedChecks(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	claimed := claimDomain(t, env, tenantCtx(), "acme.com")
	claimDomain(t, env, tenantCtx(), "pending.com")
	env.DNS.SetTXT(claimed.ChallengeName(), claimed.ChallengeValue())
	if _, err := command.NewVerifyIdentityDomain(env.Deps).Execute(tenantCtx(), command.IdentityDomainInput{Actor: admin, Domain: "acme.com"}); err != nil {
		t.Fatal(err)
	}
	recheck := command.NewRecheckIdentityDomains(env.Deps)
	readStored := func() domain.TenantDomain {
		stored, err := env.Store.FindTenantDomain(tenantCtx(), "acme.com")
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}

	env.DNS.SetTXT(claimed.ChallengeName())
	if err := recheck.Execute(context.Background()); err != nil || readStored().FailedChecks != 0 {
		t.Fatalf("a check before the day = %+v, %v", readStored(), err)
	}
	for day := 1; day <= 3; day++ {
		env.Clock.Advance(24 * time.Hour)
		if err := recheck.Execute(context.Background()); err != nil {
			t.Fatal(err)
		}
		if stored := readStored(); stored.FailedChecks != day || (day < 3) != (stored.Status == domain.DomainVerified) {
			t.Fatalf("day %d = %+v", day, stored)
		}
	}
	lost := checkLastAudit(t, env, identitytest.TenantID, domain.ActionDomainLost, domain.ResultSuccess, "")
	if lost.Actor.Channel != domain.ChannelWorker || lost.Details["failed_checks"] != 3 {
		t.Fatalf("lost = %+v", lost)
	}

	env.DNS.SetTXT(claimed.ChallengeName(), claimed.ChallengeValue())
	env.Clock.Advance(24 * time.Hour)
	if err := recheck.Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	if stored := readStored(); stored.Status != domain.DomainVerified || stored.FailedChecks != 0 {
		t.Fatalf("the record back = %+v", stored)
	}
	checkLastAudit(t, env, identitytest.TenantID, domain.ActionDomainVerified, domain.ResultSuccess, "")
	if pending, _ := env.Store.FindTenantDomain(tenantCtx(), "pending.com"); pending.Status != domain.DomainPending || pending.LastCheckedAt != nil {
		t.Fatalf("a pending domain is not rechecked: %+v", pending)
	}
}
