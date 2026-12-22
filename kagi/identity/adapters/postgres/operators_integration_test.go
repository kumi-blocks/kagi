//go:build integration

package postgres_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func TestOperatorAccessIsKeptWithItsRequest(t *testing.T) {
	h := startHarness(t)
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	platform := identitytest.WithTenant(context.Background(), identitytest.PlatformID)
	access := domain.OperatorAccess{
		TenantID: identitytest.PlatformID, UserID: ids.NewV7(), Confirmed: domain.OperatorGrant{Profiles: []string{"platform-viewer"}, Scopes: []string{}},
		GrantedBy: []string{"ana"}, ConfirmedBy: "bruno", ConfirmedAt: &at,
		Request: &domain.OperatorRequest{
			ID: ids.NewV7(), Grant: domain.OperatorGrant{Profiles: []string{}, Scopes: []string{"kagi:keys:write"}},
			RequestedBy: []string{"ana", "bruno"}, RequestedAt: at, ExpiresAt: at.Add(domain.ConfirmationTTL),
		},
	}
	save := func() {
		t.Helper()
		err := h.store.RunInTx(platform, func(ctx context.Context) error {
			if err := h.store.LockOperators(ctx); err != nil {
				return err
			}
			return h.store.SaveOperatorAccess(ctx, access)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	save()
	found, err := h.store.FindOperatorRequest(platform, access.Request.ID)
	if err != nil || !found.ConfirmedAt.Equal(at) || !found.Request.ExpiresAt.Equal(access.Request.ExpiresAt) ||
		!reflect.DeepEqual(found.Confirmed, access.Confirmed) || !reflect.DeepEqual(found.Request.Grant, access.Request.Grant) || !reflect.DeepEqual(found.Request.RequestedBy, access.Request.RequestedBy) {
		t.Fatalf("found = %+v, %v", found, err)
	}
	if _, err = h.store.FindOperatorAccess(identitytest.WithTenant(context.Background(), identitytest.TenantID), access.UserID); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("another tenant reads it: %v", err)
	}
	access.Request = nil
	save()
	if found, err = h.store.FindOperatorAccess(platform, access.UserID); err != nil || found.Request != nil {
		t.Fatalf("after = %+v, %v", found, err)
	}
}
