//go:build integration

package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func (h harness) saveInvitation(invitation domain.Invitation) error {
	ctx := identitytest.WithTenant(context.Background(), invitation.TenantID)
	return h.store.RunInTx(ctx, func(ctx context.Context) error { return h.store.SaveInvitation(ctx, invitation) })
}

// TestAnInvitationIsOfItsTenantAndIsFoundByItsToken has the invitations of two tenants under the row level security:
// only the token crosses it, and it answers one row.
func TestAnInvitationIsOfItsTenantAndIsFoundByItsToken(t *testing.T) {
	h := startHarness(t)
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	build := func(tenantID ids.UUID, token string) domain.Invitation {
		return domain.Invitation{
			ID: ids.NewV7(), TenantID: tenantID, Username: "bia", DisplayName: "Bia", Email: "bia@acme.test", TokenHash: domain.HashSignInKey(token),
			RequestedBy: "asker", RequestedAt: at, SentBy: "operator", SentAt: at, ExpiresAt: at.Add(time.Hour),
		}
	}
	other := ids.NewV7()
	first, foreign := build(identitytest.TenantID, "first"), build(other, "foreign")
	for _, invitation := range []domain.Invitation{first, foreign} {
		if err := h.saveInvitation(invitation); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.saveInvitation(build(identitytest.TenantID, "second")); err == nil {
		t.Fatal("a tenant has two invitations that are not cancelled")
	}

	platform := identitytest.WithTenant(context.Background(), identitytest.PlatformID)
	ctx := identitytest.WithTenant(context.Background(), identitytest.TenantID)
	found, err := h.store.FindInvitationByToken(platform, domain.HashSignInKey("foreign"))
	if err != nil || found.ID != foreign.ID || found.TenantID != other || found.Email != foreign.Email || !found.ExpiresAt.Equal(foreign.ExpiresAt) {
		t.Fatalf("found = %+v, %v", found, err)
	}
	if _, err = h.store.FindInvitationByToken(platform, domain.HashSignInKey("never issued")); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("a token nobody sent = %v", err)
	}
	err = h.store.RunInTx(platform, func(ctx context.Context) error {
		if _, err := h.store.FindInvitationByToken(ctx, first.TokenHash); err != nil {
			return err
		}
		_, err := h.store.FindInvitation(ctx, first.ID)
		return err
	})
	if !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("after the lookup the platform reads the row of the tenant: %v", err)
	}
	if _, err = h.store.FindInvitation(ctx, foreign.ID); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("the invitation of another tenant = %v", err)
	}
	foreign.CancelledAt = &at
	if err = h.store.RunInTx(ctx, func(ctx context.Context) error { return h.store.SaveInvitation(ctx, foreign) }); err == nil {
		t.Fatal("a tenant cancelled the invitation of another")
	}

	first.CancelledAt = &at
	second := build(identitytest.TenantID, "second")
	second.TokenHash, second.SentBy, second.SentAt = nil, "", time.Time{}
	for _, invitation := range []domain.Invitation{first, second} {
		if err = h.saveInvitation(invitation); err != nil {
			t.Fatal(err)
		}
	}
	current, err := h.store.FindCurrentInvitation(ctx)
	if err != nil || current.ID != second.ID || current.IsSent() || current.RequestedBy != "asker" || len(current.TokenHash) != 0 {
		t.Fatalf("current = %+v, %v", current, err)
	}
	list, err := h.store.ListInvitations(ctx, page.Request{Limit: 1})
	if err != nil || len(list) != 2 || list[0].ID != second.ID || list[1].CancelledAt == nil {
		t.Fatalf("list = %+v, %v", list, err)
	}
	next, err := h.store.ListInvitations(ctx, page.Request{Limit: 1, After: &page.Cursor{ID: second.ID}})
	if err != nil || len(next) != 1 || next[0].ID != first.ID {
		t.Fatalf("next = %+v, %v", next, err)
	}
}
