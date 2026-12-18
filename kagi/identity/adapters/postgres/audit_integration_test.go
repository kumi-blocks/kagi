//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-auth/go/revocation"
	"github.com/kumi-blocks/libs/kumi-auth/go/rotation"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"
	"github.com/kumi-blocks/libs/kumi-events/go/auditfact"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	pgstore "github.com/kumi-blocks/libs/kumi-store/go/postgres"
	"github.com/kumi-blocks/libs/kumi-testkit/go/pgtest"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/postgres"
	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
	"github.com/kumi-blocks/kagi/kagi/migrations"
	"github.com/kumi-blocks/kagi/kagi/platform/migrate"
)

const baseSchema = "kumi"

type auditRow struct {
	action, result, errorCode string
}

type factRow struct {
	eventType, topic string
	headers          map[string]string
	fact             auditfact.Fact
}

type harness struct {
	env   identitytest.Env
	store *postgres.Store
	admin string
}

func startHarness(t *testing.T) harness {
	t.Helper()
	ctx := context.Background()
	pg, err := pgtest.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Terminate)
	db, err := pg.CreateDatabase(ctx, "kagi")
	if err != nil {
		t.Fatal(err)
	}
	migrator, err := migrate.New(slog.New(slog.DiscardHandler), migrate.Options{
		DatabaseURL: db.AdminURL, AppRole: pgtest.AppRole, Source: migrations.FS, BaseSchemas: []string{baseSchema},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = migrator.Up(ctx); err != nil {
		t.Fatal(err)
	}
	pool, err := pgstore.NewPool(ctx, pgstore.Config{URL: db.AppURL, MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store := postgres.NewStore(pgstore.NewDB(pool, pgstore.WithSchema(baseSchema, migrate.Groups[0])))
	env := identitytest.NewEnv()
	env.Deps.UoW, env.Deps.Tenants, env.Deps.Audit, env.Deps.Events = store, store, store, store
	return harness{env: env, store: store, admin: db.AdminURL}
}

func (h harness) readAudit(t *testing.T, id string) (auditRow, factRow, int) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, h.admin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	schema := migrate.BuildSchemaName(baseSchema, migrate.Groups[0])
	found := 0
	var a auditRow
	err = conn.QueryRow(ctx, "SELECT action, result, coalesce(error_code, '') FROM "+schema+".audit_log WHERE id = $1", id).
		Scan(&a.action, &a.result, &a.errorCode)
	if err == nil {
		found++
	} else if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	var f factRow
	var payload []byte
	err = conn.QueryRow(ctx, "SELECT event_type, topic, headers, payload FROM "+schema+".outbox WHERE id = $1", id).
		Scan(&f.eventType, &f.topic, &f.headers, &payload)
	if err == nil {
		found++
		if f.fact, err = auditfact.ParseFact(payload); err != nil {
			t.Fatal(err)
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	return a, f, found
}

func (h harness) listAuditIDs(t *testing.T) []string {
	t.Helper()
	ctx := identitytest.WithTenant(context.Background(), identitytest.TenantID)
	entries, err := h.store.ListAudit(ctx, page.Request{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	result := make([]string, 0, len(entries))
	for _, e := range entries {
		result = append(result, e.ID.String())
	}
	return result
}

func expectFact(t *testing.T, f factRow, action, result, code string, actor cloudevent.Actor) {
	t.Helper()
	switch {
	case f.eventType != "kagi.audit.recorded.v1", f.topic != "kagi.audit.v1":
		t.Fatalf("outbox row = %s on %s", f.eventType, f.topic)
	case f.fact.Action != action, f.fact.Result != result, f.fact.ErrorCode != code, f.fact.Channel != string(domain.ChannelAPI):
		t.Fatalf("fact = %+v", f.fact)
	case f.headers[cloudevent.HeaderActorID] != actor.ID, f.headers[cloudevent.HeaderActorType] != actor.Type:
		t.Fatalf("actor headers = %v, want %+v", f.headers, actor)
	}
}

func TestEveryAuditEntryIsAlsoAnAuditFactInTheSameTransaction(t *testing.T) {
	h := startHarness(t)
	ctx := identitytest.WithTenant(context.Background(), identitytest.TenantID)

	adminID := ids.NewV7()
	held := h.env.Deps.Catalog.ComputeEffectiveScopes([]string{domain.ProfileTenantAdmin}, nil, false)
	h.env.Directory.Users[adminID] = domain.User{
		ID: adminID, TenantID: identitytest.TenantID, Username: "admin", Enabled: true, Profiles: []string{domain.ProfileTenantAdmin}, EffectiveScopes: held,
	}
	user := domain.Actor{Subject: adminID.String(), ClientID: "acme.console", Channel: domain.ChannelAPI, IP: "10.0.0.1"}
	created, err := command.NewCreateUser(h.env.Deps).Execute(ctx, command.CreateUserInput{
		Actor: user, Username: "maria", Password: "correct horse battery", Profiles: []string{domain.ProfileTenantAdmin},
	})
	if err != nil {
		t.Fatal(err)
	}
	app := domain.Actor{Subject: "acme.admin", ClientID: "acme.admin", Channel: domain.ChannelAPI, IP: "10.0.0.2"}
	_, err = command.NewCreateUser(h.env.Deps).Execute(ctx, command.CreateUserInput{Actor: app, Username: "joao", Password: "short"})
	if err == nil {
		t.Fatal("a weak password was accepted")
	}

	entries := h.listAuditIDs(t)
	if len(entries) != 2 {
		t.Fatalf("audit entries = %v", entries)
	}
	failure, success := entries[0], entries[1]

	a, f, found := h.readAudit(t, success)
	if found != 2 || a != (auditRow{action: domain.ActionUserCreated, result: "success"}) {
		t.Fatalf("success: found %d, audit_log = %+v", found, a)
	}
	expectFact(t, f, domain.ActionUserCreated, auditfact.ResultSuccess, "", cloudevent.Actor{ID: adminID.String(), Type: cloudevent.ActorUser})
	if f.fact.ID.String() != success || f.fact.TargetType != string(domain.TargetUser) || f.fact.TargetID != created.ID.String() || f.fact.ClientIP != "10.0.0.1" || f.fact.ActorLabel != "" {
		t.Fatalf("success fact = %+v", f.fact)
	}

	code := string(domain.ErrPasswordPolicyViolation.Code)
	a, f, found = h.readAudit(t, failure)
	if found != 2 || a != (auditRow{action: domain.ActionUserCreated, result: "failure", errorCode: code}) {
		t.Fatalf("failure: found %d, audit_log = %+v", found, a)
	}
	expectFact(t, f, domain.ActionUserCreated, auditfact.ResultFailure, code, cloudevent.Actor{ID: "acme.admin", Type: cloudevent.ActorApp})
}

func TestARolledBackChangeLeavesNeitherTheEntryNorTheFact(t *testing.T) {
	h := startHarness(t)
	ctx := identitytest.WithTenant(context.Background(), identitytest.TenantID)
	id := ids.NewV7()
	boom := errors.New("the change failed after the audit")

	err := h.store.RunInTx(ctx, func(ctx context.Context) error {
		if err := h.store.RecordAudit(ctx, domain.AuditEntry{
			ID: id, TenantID: identitytest.TenantID, Actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker),
			Action: domain.ActionTenantProvisioned, TargetType: domain.TargetTenant, TargetID: identitytest.TenantID.String(),
			Result: domain.ResultSuccess, CreatedAt: identitytest.Start,
		}); err != nil {
			return err
		}
		if _, f, found := h.readAudit(t, id.String()); found != 0 {
			t.Errorf("uncommitted rows visible: %+v", f)
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if _, _, found := h.readAudit(t, id.String()); found != 0 {
		t.Fatalf("a rolled back change left %d rows", found)
	}
}

func TestWorkerFactsActAsTheSystem(t *testing.T) {
	h := startHarness(t)
	if err := command.NewProvisionTenant(h.env.Deps).Execute(context.Background(), identitytest.TenantID); err != nil {
		t.Fatal(err)
	}
	entries := h.listAuditIDs(t)
	if len(entries) == 0 {
		t.Fatal("provisioning wrote no audit entry")
	}
	_, f, found := h.readAudit(t, entries[len(entries)-1])
	if found != 2 || f.fact.Action != domain.ActionTenantProvisioned || f.fact.Channel != string(domain.ChannelWorker) ||
		f.headers[cloudevent.HeaderActorID] != domain.SubjectKagi || f.headers[cloudevent.HeaderActorType] != cloudevent.ActorSystem {
		t.Fatalf("found %d, fact = %+v, headers = %v", found, f.fact, f.headers)
	}
}

// TestEveryOutboxRowIsANameTheRelayPublishes runs what the relay checks on every row the store writes: a type the
// relay refused would stay in the outbox and never reach the products (ADR 25).
func TestEveryOutboxRowIsANameTheRelayPublishes(t *testing.T) {
	h := startHarness(t)
	ctx := identitytest.WithTenant(context.Background(), identitytest.TenantID)
	err := h.store.RunInTx(ctx, func(ctx context.Context) error {
		if err := h.store.RecordRevocation(ctx, domain.Revocation{TenantID: identitytest.TenantID, Subject: "user-1", NotBefore: identitytest.Start}); err != nil {
			return err
		}
		return h.store.RecordKeyRotation(ctx, domain.KeyRotation{TenantID: identitytest.TenantID, KID: "kid-2", PreviousKID: "kid-1", ActivatesAt: identitytest.Start})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := command.NewProvisionTenant(h.env.Deps).Execute(context.Background(), identitytest.TenantID); err != nil {
		t.Fatal(err)
	}
	types := map[string]string{}
	for eventType, topic := range h.listOutbox(t) {
		if err := cloudevent.ValidateNames(cloudevent.BuildSource("kagi"), eventType); err != nil {
			t.Errorf("the relay refuses %s: %v", eventType, err)
		}
		types[eventType] = topic
	}
	if types[revocation.EventType] != revocation.DefaultTopic || types[rotation.EventType] != rotation.DefaultTopic || types[auditfact.BuildType("kagi")] == "" {
		t.Fatalf("outbox types = %v", types)
	}
}

func (h harness) listOutbox(t *testing.T) map[string]string {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, h.admin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, "SELECT event_type, topic FROM "+migrate.BuildSchemaName(baseSchema, migrate.Groups[0])+".outbox")
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]string{}
	for rows.Next() {
		var eventType, topic string
		if err = rows.Scan(&eventType, &topic); err != nil {
			t.Fatal(err)
		}
		result[eventType] = topic
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}
