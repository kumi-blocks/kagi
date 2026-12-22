package domain

import (
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// InitialCredential is a temporary password Kagi issued to a person, and who asked for it: the tenant itself or, before
// the invitations, the platform (ADR 29). The identity provider keeps whether the person changed it.
type InitialCredential struct {
	TenantID        ids.UUID
	UserID          ids.UUID
	IssuedByTenant  ids.UUID
	IssuedBySubject string
	IssuedAt        time.Time
	ExpiresAt       time.Time
	CancelledAt     *time.Time
	// EnteredAt is when the person first entered the tenant, by password or by SSO.
	EnteredAt *time.Time
}
