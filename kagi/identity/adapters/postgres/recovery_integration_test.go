//go:build integration

package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func TestARecoveryIsFoundByItsTokenAndByItsTenantOnly(t *testing.T) {
	h := startHarness(t)
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	own := identitytest.WithTenant(context.Background(), identitytest.TenantID)
	platform := identitytest.WithTenant(context.Background(), identitytest.PlatformID)
	contact := domain.RecoveryContact{TenantID: identitytest.TenantID, Email: "contact@acme.test", SetBy: "ana", SetAt: at}
	recovery := domain.Recovery{
		ID: ids.NewV7(), TenantID: identitytest.TenantID, TokenHash: domain.HashSignInKey("token"), RequestedBy: "bruno", RequestedAt: at,
		UsableAt: at.Add(domain.RecoveryWait), ExpiresAt: at.Add(2 * domain.RecoveryWait),
	}
	save := func() {
		t.Helper()
		err := h.store.RunInTx(own, func(ctx context.Context) error {
			if err := h.store.SaveRecoveryContact(ctx, contact); err != nil {
				return err
			}
			return h.store.SaveRecovery(ctx, recovery)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	save()
	contact.Email, recovery.CancelledBy, recovery.CancelledAt = "other@acme.test", "ana", &at
	save()
	if found, err := h.store.FindRecoveryContact(own); err != nil || found.Email != contact.Email {
		t.Fatalf("contact = %+v, %v", found, err)
	}
	if _, err := h.store.FindRecoveryContact(platform); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("another tenant reads the contact: %v", err)
	}
	if _, err := h.store.FindLastRecovery(platform); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("another tenant reads the recovery: %v", err)
	}
	found, err := h.store.FindRecoveryByToken(platform, recovery.TokenHash)
	if err != nil || found.ID != recovery.ID || found.CancelledAt == nil || !found.UsableAt.Equal(recovery.UsableAt) {
		t.Fatalf("by the token = %+v, %v", found, err)
	}
	if err = h.store.RunInTx(own, h.store.DeleteRecoveryContact); err != nil {
		t.Fatal(err)
	}
	if _, err = h.store.FindRecoveryContact(own); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("after the removal: %v", err)
	}
}
