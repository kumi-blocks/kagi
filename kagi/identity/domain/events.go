package domain

import (
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// Revocation makes every product refuse the tokens of the tenant, or of one subject or client, issued before
// NotBefore (KUM-79). Without Subject and ClientID it covers the whole tenant.
type Revocation struct {
	TenantID  ids.UUID
	Subject   string
	ClientID  string
	NotBefore time.Time
}

// KeyRotation announces a signing key published in the JWKS that signs from ActivatesAt (ADR-0031 §4).
type KeyRotation struct {
	TenantID    ids.UUID
	KID         string
	PreviousKID string
	ActivatesAt time.Time
}
