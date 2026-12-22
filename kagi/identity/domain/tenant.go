package domain

import (
	"slices"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

type Status string

const (
	StatusProvisioning Status = "provisioning"
	StatusActive       Status = "active"
	StatusSuspended    Status = "suspended"
	StatusClosed       Status = "closed"
)

// Tenant is Kagi's registry entry of a Kanri tenant (ADR 21). Products has the products it contracted and the
// extensions available to it, on or off (ADR 41): a BYOC tenant has only kiroku. Version is the Kanri version of the
// status and the products, so an older state never undoes a newer one.
type Tenant struct {
	ID            ids.UUID
	Status        Status
	Products      []string
	Version       int64
	ProvisionedAt *time.Time
	// ClosedAt is when the tenant entered closed; PurgedAt is when Kagi removed its files after the retention.
	ClosedAt *time.Time
	PurgedAt *time.Time
	// EnteredAt is when a person first entered the tenant, by password or by SSO, and is never cleared.
	EnteredAt *time.Time
}

func (t Tenant) IsProvisioned() bool { return t.ProvisionedAt != nil }

func (t Tenant) IsActive() bool { return t.Status == StatusActive }

// AllowsBlock says a scope of the block may be given in the tenant: Kagi and the Kanri are always there, and a product
// or an extension only when in Products, once Kagi knows them (version above 0: the state came from the Kanri).
func (t Tenant) AllowsBlock(block string) bool {
	return t.Version == 0 || block == IdentityBlock || block == ControlPlaneBlock || slices.Contains(t.Products, block)
}

func (t Tenant) IsEntered() bool { return t.EnteredAt != nil }

func (t Tenant) IsClosed() bool { return t.Status == StatusClosed }

// MarkClosedAt keeps when the tenant entered closed, from the state before next: leaving closed forgets it.
func (t Tenant) MarkClosedAt(previous Tenant, now time.Time) Tenant {
	switch {
	case !t.IsClosed():
		t.ClosedAt = nil
	case !previous.IsClosed():
		t.ClosedAt = &now
	}
	return t
}

func (t Tenant) IsUsable() bool { return t.IsProvisioned() && t.IsActive() }

// ApplyState answers the tenant with the state of version and whether it changed: the version Kagi already applied
// changes nothing, and an older one is a StaleVersionError.
func (t Tenant) ApplyState(status Status, products []string, version int64) (Tenant, bool, error) {
	switch {
	case version < t.Version:
		return t, false, &StaleVersionError{TenantID: t.ID, AppliedVersion: t.Version}
	case version == t.Version:
		return t, false, nil
	}
	t.Status, t.Products, t.Version = status, normalizeProducts(products), version
	return t, true, nil
}

func normalizeProducts(products []string) []string {
	out := slices.Clone(products)
	if out == nil {
		out = []string{}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
