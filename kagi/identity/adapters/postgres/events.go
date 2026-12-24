package postgres

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-auth/go/revocation"
	"github.com/kumi-blocks/libs/kumi-auth/go/rotation"
	"github.com/kumi-blocks/libs/kumi-events/go/auditfact"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	"github.com/kumi-blocks/libs/kumi-store/go/outbox"

	"github.com/kumi-blocks/kagi/kagi/identity/contract"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// The event names and topics are those the kumi-auth watchers read, taken from them so both sides change together
// (ADR 03, ADR 25).
const (
	AccessTopic         = revocation.DefaultTopic
	AccessRevokedType   = revocation.EventType
	KeyTopic            = rotation.DefaultTopic
	KeyRotatedType      = rotation.EventType
	aggregateAccess     = "access"
	aggregateSigningKey = "signing_key"
)

// auditProduct names the audit fact Kagi publishes for Kiroku: kagi.audit.recorded.v1 on kagi.audit.v1 (ADR 23).
const auditProduct = "kagi"

// unknownTarget stands for the target of a change that failed before it had an id, such as an app refused on
// create: the audit log keeps an empty id, the fact needs one.
const unknownTarget = "unknown"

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

// writeAuditFact puts the audit entry in the outbox as kagi.audit.recorded.v1, in the transaction of the entry.
func writeAuditFact(ctx context.Context, tx pgx.Tx, e domain.AuditEntry) error {
	headers, err := cloudevent.BuildHeaders(ctx, buildEventActor(e.Actor))
	if err != nil {
		return err
	}
	message, err := auditfact.BuildMessage(auditProduct, e.TenantID, toAuditFact(e), headers)
	if err != nil {
		return err
	}
	return outbox.Write(ctx, tx, message)
}

// toAuditFact leaves out the name of an operator in the trail of a customer, who sees that Kumi acted, and by which id,
// not who the operator is (ADR 27).
func toAuditFact(e domain.AuditEntry) auditfact.Fact {
	label := e.Actor.Label
	if e.ByOperator {
		label = ""
	}
	targetID := e.TargetID
	if targetID == "" {
		targetID = unknownTarget
	}
	return auditfact.Fact{
		ID:         e.ID,
		Action:     e.Action,
		TargetType: string(e.TargetType),
		TargetID:   targetID,
		Result:     string(e.Result),
		ErrorCode:  e.ErrorCode,
		ActorLabel: label,
		ClientIP:   e.Actor.IP,
		Channel:    string(e.Actor.Channel),
		Details:    e.Details,
		Operator:   buildOperator(e),
		OccurredAt: e.CreatedAt,
	}
}

func buildOperator(e domain.AuditEntry) *auditfact.Operator {
	if !e.ByOperator {
		return nil
	}
	return &auditfact.Operator{ID: buildEventActor(e.Actor).ID, Role: auditfact.RoleKumiOperator, MFA: e.Actor.MFA}
}

// buildEventActor follows auth.BuildEventActor: events and workers act as the system subject, a person as the user, and
// an app or a service as the app.
func buildEventActor(a domain.Actor) cloudevent.Actor {
	switch {
	case a.Channel == domain.ChannelEvent || a.Channel == domain.ChannelWorker:
		return cloudevent.Actor{ID: cmp.Or(a.Subject, domain.SubjectKagi), Type: cloudevent.ActorSystem}
	case a.Caller.IsPerson():
		return cloudevent.Actor{ID: a.Subject, Type: cloudevent.ActorUser}
	case a.ClientID != "":
		return cloudevent.Actor{ID: a.ClientID, Type: cloudevent.ActorApp}
	default:
		return cloudevent.Actor{}
	}
}
