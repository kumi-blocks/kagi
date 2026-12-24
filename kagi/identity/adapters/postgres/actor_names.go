package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/actorfact"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	"github.com/kumi-blocks/libs/kumi-store/go/outbox"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// ActorTopic is the compacted topic of the names of people and apps (ADR 27).
var ActorTopic = actorfact.BuildTopic(auditProduct)

// Both statements answer no row when there is nothing to publish. The time of a new name is always after the one it
// replaces: the reader keeps the newest, and the clocks of two replicas differ.
const (
	publishActorName = `INSERT INTO actor_names (tenant_id, actor_id, label, published_at) VALUES ($1, $2, $3, $4)
ON CONFLICT (tenant_id, actor_id) DO UPDATE SET label = EXCLUDED.label,
	published_at = GREATEST(EXCLUDED.published_at, actor_names.published_at + interval '1 microsecond')
WHERE actor_names.forgotten_at IS NULL AND actor_names.label <> EXCLUDED.label
RETURNING published_at`

	forgetActorName = `INSERT INTO actor_names (tenant_id, actor_id, label, published_at, forgotten_at) VALUES ($1, $2, '', $3, $3)
ON CONFLICT (tenant_id, actor_id) DO UPDATE SET label = '', published_at = EXCLUDED.published_at, forgotten_at = EXCLUDED.forgotten_at
WHERE actor_names.forgotten_at IS NULL
RETURNING published_at`
)

func (s *Store) PublishActorName(ctx context.Context, name domain.ActorName, at time.Time) (bool, error) {
	return s.publishActor(ctx, "publish_actor_name", publishActorName, []any{name.TenantID, name.ActorID, name.Label, at},
		func(at time.Time, headers map[string]string) (outbox.Message, error) {
			return actorfact.BuildLabeled(auditProduct, name.TenantID,
				actorfact.Labeled{ActorID: name.ActorID, ActorType: name.ActorType, Label: name.Label, OccurredAt: at}, headers)
		})
}

func (s *Store) ForgetActorName(ctx context.Context, tenantID ids.UUID, actorID string, at time.Time) error {
	_, err := s.publishActor(ctx, "forget_actor_name", forgetActorName, []any{tenantID, actorID, at},
		func(at time.Time, headers map[string]string) (outbox.Message, error) {
			return actorfact.BuildForgotten(auditProduct, tenantID, actorfact.Forgotten{ActorID: actorID, OccurredAt: at}, headers)
		})
	return err
}

// publishActor writes the fact in the transaction of the row that says it was published.
func (s *Store) publishActor(ctx context.Context, operation, sql string, args []any, build func(time.Time, map[string]string) (outbox.Message, error)) (bool, error) {
	published := false
	err := s.runOperation(ctx, operation, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		err := tx.QueryRow(ctx, sql, args...).Scan(&at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("identity: %s: %w", operation, err)
		}
		message, err := build(at.UTC(), cloudevent.BuildTraceHeaders(ctx))
		if err != nil {
			return err
		}
		published = true
		return outbox.Write(ctx, tx, message)
	})
	return published && err == nil, err
}

// ListPublishedNames relies on RLS for the tenant.
func (s *Store) ListPublishedNames(ctx context.Context) (map[string]string, error) {
	labels := map[string]string{}
	err := s.runOperation(ctx, "list_published_names", func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT actor_id, label FROM actor_names")
		if err != nil {
			return err
		}
		var actorID, label string
		_, err = pgx.ForEachRow(rows, []any{&actorID, &label}, func() error {
			labels[actorID] = label
			return nil
		})
		return err
	})
	return labels, err
}
