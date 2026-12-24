//go:build integration

package postgres_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/actorfact"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/postgres"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
	"github.com/kumi-blocks/kagi/kagi/platform/migrate"
)

type actorEvent struct {
	eventType, payload string
	at                 time.Time
}

func (h harness) listActorEvents(t *testing.T, actorID string) []actorEvent {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, h.admin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, "SELECT event_type, convert_from(payload, 'UTF8'), created_at FROM "+migrate.BuildSchemaName(baseSchema, migrate.Groups[0])+
		".outbox WHERE topic = $1 AND aggregate_id = $2 ORDER BY created_at", postgres.ActorTopic, actorID)
	if err != nil {
		t.Fatal(err)
	}
	events, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (actorEvent, error) {
		var e actorEvent
		scanErr := row.Scan(&e.eventType, &e.payload, &e.at)
		return e, scanErr
	})
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func TestANameIsPublishedOnceAndForgottenForGood(t *testing.T) {
	h := startHarness(t)
	ctx := identitytest.WithTenant(context.Background(), identitytest.TenantID)
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	name := domain.ActorName{TenantID: identitytest.TenantID, ActorID: ids.NewV7().String(), ActorType: cloudevent.ActorUser, Label: "Ana"}
	publish := func(label string, at time.Time) (published bool) {
		t.Helper()
		name.Label = label
		err := h.store.RunInTx(ctx, func(ctx context.Context) error {
			var err error
			published, err = h.store.PublishActorName(ctx, name, at)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return published
	}
	forget := func() {
		t.Helper()
		err := h.store.RunInTx(ctx, func(ctx context.Context) error {
			return h.store.ForgetActorName(ctx, name.TenantID, name.ActorID, at)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// the clock of the second replica is behind, and its name still comes after the first
	if !publish("Ana", at) || publish("Ana", at) || !publish("Ana Souza", at.Add(-time.Minute)) {
		t.Fatal("a name is published when it is new or changed, and only then")
	}
	events := h.listActorEvents(t, name.ActorID)
	if len(events) != 2 || !events[1].at.After(events[0].at) || events[1].eventType != actorfact.BuildType("kagi", actorfact.FactLabeled) {
		t.Fatalf("events = %+v", events)
	}

	forget()
	forget()
	if publish("Ana", at.Add(time.Hour)) {
		t.Fatal("a forgotten person got a name")
	}
	count := 0
	for _, e := range h.listActorEvents(t, name.ActorID) {
		if e.eventType == actorfact.BuildType("kagi", actorfact.FactForgotten) {
			count++
		}
	}
	if total := len(h.listActorEvents(t, name.ActorID)); count != 1 || total != 3 {
		t.Fatalf("forgotten = %d of %d events", count, total)
	}
	labels, err := h.store.ListPublishedNames(ctx)
	if label, known := labels[name.ActorID]; err != nil || !known || label != "" {
		t.Fatalf("labels = %v, %v", labels, err)
	}
	if labels, err = h.store.ListPublishedNames(identitytest.WithTenant(context.Background(), identitytest.PlatformID)); err != nil || len(labels) != 0 {
		t.Fatalf("another tenant reads %v, %v", labels, err)
	}
}

func TestReplicasPublishANameOnceAndNeverAfterAForget(t *testing.T) {
	h := startHarness(t)
	ctx := identitytest.WithTenant(context.Background(), identitytest.TenantID)
	for i := range 30 {
		name := domain.ActorName{TenantID: identitytest.TenantID, ActorID: fmt.Sprintf("actor-%d", i), ActorType: cloudevent.ActorUser, Label: "Ana"}
		var wg sync.WaitGroup
		run := func(fn func(context.Context) error) {
			wg.Go(func() {
				if err := h.store.RunInTx(ctx, fn); err != nil {
					t.Error(err)
				}
			})
		}
		for range 2 {
			run(func(ctx context.Context) error {
				_, err := h.store.PublishActorName(ctx, name, time.Now())
				return err
			})
		}
		run(func(ctx context.Context) error {
			return h.store.ForgetActorName(ctx, name.TenantID, name.ActorID, time.Now())
		})
		wg.Wait()
		labeled, forgotten := 0, 0
		for _, e := range h.listActorEvents(t, name.ActorID) {
			if e.eventType == actorfact.BuildType("kagi", actorfact.FactLabeled) {
				labeled++
			} else {
				forgotten++
			}
		}
		if labeled > 1 || forgotten != 1 {
			t.Fatalf("actor %d: %d names and %d forgets", i, labeled, forgotten)
		}
		if labels, err := h.store.ListPublishedNames(ctx); err != nil || labels[name.ActorID] != "" {
			t.Fatalf("labels = %v, %v", labels, err)
		}
	}
}
