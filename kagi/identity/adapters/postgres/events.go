package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	"github.com/kumi-blocks/libs/kumi-store/go/outbox"

	"github.com/kumi-blocks/kagi/kagi/identity/contract"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// The event names and topics are the contract kumi-auth watches (KUM-79, ADR-0031 §4).
const (
	AccessTopic         = "kagi.access.v1"
	AccessRevokedType   = "kagi.access.revoked"
	KeyTopic            = "kagi.key.v1"
	KeyRotatedType      = "kagi.key.rotated"
	aggregateAccess     = "access"
	aggregateSigningKey = "signing_key"
)

func (s *Store) RecordRevocation(ctx context.Context, revocation domain.Revocation) error {
	aggregateID := revocation.TenantID.String()
	switch {
	case revocation.Subject != "":
		aggregateID = "subject:" + revocation.Subject
	case revocation.ClientID != "":
		aggregateID = "client:" + revocation.ClientID
	}
	return s.writeEvent(ctx, "record_revocation", outbox.Message{
		TenantID:         revocation.TenantID,
		AggregateType:    aggregateAccess,
		AggregateID:      aggregateID,
		AggregateVersion: revocation.NotBefore.UnixMilli(),
		EventType:        AccessRevokedType,
		Topic:            AccessTopic,
	}, contract.ToAccessRevoked(revocation))
}

func (s *Store) RecordKeyRotation(ctx context.Context, rotation domain.KeyRotation) error {
	return s.writeEvent(ctx, "record_key_rotation", outbox.Message{
		TenantID:         rotation.TenantID,
		AggregateType:    aggregateSigningKey,
		AggregateID:      rotation.KID,
		AggregateVersion: rotation.ActivatesAt.UnixMilli(),
		EventType:        KeyRotatedType,
		Topic:            KeyTopic,
	}, contract.ToKeyRotated(rotation))
}

func (s *Store) writeEvent(ctx context.Context, operation string, message outbox.Message, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("identity: encode event payload: %w", err)
	}
	message.Payload = payload
	message.Headers = cloudevent.BuildTraceHeaders(ctx)
	return s.runOperation(ctx, operation, func(ctx context.Context, tx pgx.Tx) error {
		return outbox.Write(ctx, tx, message)
	})
}
