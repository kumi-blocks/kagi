package domain

import (
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

type Status string

const (
	StatusActive    Status = "active"
	StatusSuspended Status = "suspended"
)

func ParseStatus(s string) (Status, bool) {
	switch Status(s) {
	case StatusActive, StatusSuspended:
		return Status(s), true
	}
	return "", false
}

// Tenant is Kagi's registry entry of a Hashira tenant. StatusVersion is the Hashira tenant version the status came
// with, so an older event never undoes a newer one. A tenant known only from a status event is not provisioned yet.
type Tenant struct {
	ID            ids.UUID
	Status        Status
	StatusVersion int64
	ProvisionedAt *time.Time
}

func (t Tenant) IsProvisioned() bool { return t.ProvisionedAt != nil }

func (t Tenant) IsUsable() bool { return t.IsProvisioned() && t.Status == StatusActive }

// ApplyStatus keeps the status of the newest version; it answers whether the status or its version changed.
func (t Tenant) ApplyStatus(status Status, version int64) (Tenant, bool) {
	if version < t.StatusVersion || (version == t.StatusVersion && status == t.Status) {
		return t, false
	}
	t.Status, t.StatusVersion = status, version
	return t, true
}
