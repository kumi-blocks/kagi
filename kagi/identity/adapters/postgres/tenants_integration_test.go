//go:build integration

package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func TestTheTenantsTableKeepsWhenATenantClosedAndWasPurged(t *testing.T) {
	h := startHarness(t)
	ctx := identitytest.WithTenant(context.Background(), identitytest.PlatformID)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	old, recent := now.Add(-100*24*time.Hour), now.Add(-time.Hour)
	tenants := []domain.Tenant{
		{ID: ids.NewV7(), Status: domain.StatusClosed, Products: []string{}, Version: 3, ProvisionedAt: &old, ClosedAt: &old},
		{ID: ids.NewV7(), Status: domain.StatusClosed, Products: []string{}, Version: 3, ProvisionedAt: &old, ClosedAt: &recent},
		{ID: ids.NewV7(), Status: domain.StatusClosed, Products: []string{}, Version: 3, ProvisionedAt: &old, ClosedAt: &old, PurgedAt: &recent},
		{ID: ids.NewV7(), Status: domain.StatusActive, Products: []string{}, Version: 2, ProvisionedAt: &old},
	}
	for _, tenant := range tenants {
		err := h.env.Deps.UoW.RunInTx(ctx, func(ctx context.Context) error { return h.store.SaveTenant(ctx, tenant) })
		if err != nil {
			t.Fatal(err)
		}
	}
	purgeable, err := h.store.ListPurgeableTenants(ctx, now.Add(-90*24*time.Hour), 10)
	if err != nil || len(purgeable) != 1 || purgeable[0].ID != tenants[0].ID || !purgeable[0].ClosedAt.Equal(old) || purgeable[0].PurgedAt != nil {
		t.Fatalf("purgeable = %+v, %v", purgeable, err)
	}
	got, err := h.store.GetTenant(ctx, tenants[2].ID)
	if err != nil || got.PurgedAt == nil || !got.PurgedAt.Equal(recent) {
		t.Fatalf("purged = %+v, %v", got, err)
	}
}
