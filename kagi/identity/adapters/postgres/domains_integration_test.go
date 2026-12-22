//go:build integration

package postgres_test

import (
	"context"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

// TestTheTenantDomainsTableGivesAVerifiedDomainToOneTenant runs the domain use cases on Postgres: RLS keeps each
// tenant's claims apart, the unique partial index refuses the second verification as domain_taken, and the audit log
// takes the domain target.
func TestTheTenantDomainsTableGivesAVerifiedDomainToOneTenant(t *testing.T) {
	h := startHarness(t)
	h.env.Deps.Domains = h.store
	other := ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x03}
	ctxA := identitytest.WithTenant(context.Background(), identitytest.TenantID)
	ctxB := identitytest.WithTenant(context.Background(), other)
	inA := command.IdentityDomainInput{Actor: h.seedAdmin(identitytest.TenantID), Domain: "acme.com"}
	inB := command.IdentityDomainInput{Actor: h.seedAdmin(other), Domain: "acme.com"}

	claimA, err := command.NewClaimIdentityDomain(h.env.Deps).Execute(ctxA, inA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = command.NewClaimIdentityDomain(h.env.Deps).Execute(ctxA, inA); !errs.HasCode(err, errs.Conflict) {
		t.Fatalf("claimed twice = %v", err)
	}
	claimB, err := command.NewClaimIdentityDomain(h.env.Deps).Execute(ctxB, inB)
	if err != nil {
		t.Fatal(err)
	}
	if listed, err := h.store.ListTenantDomains(ctxB); err != nil || len(listed) != 1 || listed[0].Token != claimB.Token {
		t.Fatalf("RLS: tenant B lists %+v, %v", listed, err)
	}

	h.env.DNS.SetTXT(claimA.ChallengeName(), claimA.ChallengeValue(), claimB.ChallengeValue())
	verify := command.NewVerifyIdentityDomain(h.env.Deps)
	verified, err := verify.Execute(ctxA, inA)
	if err != nil || verified.Status != domain.DomainVerified {
		t.Fatalf("verified = %+v, %v", verified, err)
	}
	if stored, err := h.store.FindTenantDomain(ctxA, "acme.com"); err != nil || stored.Status != domain.DomainVerified || stored.VerifiedAt == nil {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	if _, err = verify.Execute(ctxB, inB); !errs.HasCode(err, domain.ErrDomainTaken) {
		t.Fatalf("second verification = %v", err)
	}
	if stored, _ := h.store.FindTenantDomain(ctxB, "acme.com"); stored.Status != domain.DomainPending {
		t.Fatalf("tenant B after the refusal = %+v", stored)
	}
	entries, err := h.store.ListAudit(ctxB, page.Request{Limit: 10})
	if err != nil || len(entries) != 2 || entries[0].Action != domain.ActionDomainVerified || entries[0].Result != domain.ResultFailure ||
		entries[0].ErrorCode != string(domain.ErrDomainTaken.Code) || entries[0].TargetType != domain.TargetDomain {
		t.Fatalf("tenant B audit = %+v, %v", entries, err)
	}

	if err = command.NewDeleteIdentityDomain(h.env.Deps).Execute(ctxA, inA); err != nil {
		t.Fatal(err)
	}
	if verified, err = verify.Execute(ctxB, inB); err != nil || verified.Status != domain.DomainVerified {
		t.Fatalf("tenant B once A let it go = %+v, %v", verified, err)
	}
}

func (h harness) seedAdmin(tenantID ids.UUID) domain.Actor {
	id := ids.NewV7()
	h.env.Directory.Users[id] = domain.User{
		ID: id, TenantID: tenantID, Username: "admin", Enabled: true, Profiles: []string{domain.ProfileTenantAdmin},
		EffectiveScopes: h.env.Deps.Catalog.ComputeEffectiveScopes([]string{domain.ProfileTenantAdmin}, nil, false),
	}
	return domain.Actor{Subject: id.String(), ClientID: "tid.console", Caller: auth.CallerPerson, Channel: domain.ChannelAPI, IP: "10.0.0.1", MFA: true}
}
