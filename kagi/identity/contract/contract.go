// Package contract has the payloads of the events Kagi publishes; kumi-auth reads them (KUM-79, ADR-0031 §4).
package contract

import (
	"time"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type AccessRevoked struct {
	ClientID  string    `json:"client_id,omitempty"`
	NotBefore time.Time `json:"not_before"`
	Subject   string    `json:"subject,omitempty"`
	TenantID  string    `json:"tenant_id"`
}

type KeyRotated struct {
	ActivatesAt time.Time `json:"activates_at"`
	KID         string    `json:"kid"`
	PreviousKID string    `json:"previous_kid"`
	TenantID    string    `json:"tenant_id"`
}

func ToAccessRevoked(r domain.Revocation) AccessRevoked {
	return AccessRevoked{ClientID: r.ClientID, NotBefore: r.NotBefore.UTC(), Subject: r.Subject, TenantID: r.TenantID.String()}
}

func ToKeyRotated(r domain.KeyRotation) KeyRotated {
	return KeyRotated{ActivatesAt: r.ActivatesAt.UTC(), KID: r.KID, PreviousKID: r.PreviousKID, TenantID: r.TenantID.String()}
}
