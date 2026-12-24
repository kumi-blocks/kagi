//go:build integration

package postgres_test

import (
	"context"
	"io/fs"
	"log/slog"
	"net/url"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	pgstore "github.com/kumi-blocks/libs/kumi-store/go/postgres"
	"github.com/kumi-blocks/libs/kumi-testkit/go/pgtest"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/postgres"
	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
	"github.com/kumi-blocks/kagi/kagi/migrations"
	"github.com/kumi-blocks/kagi/kagi/platform/migrate"
)

const entryMigration = "identity/00013_tenant_entry.sql"

func (h harness) enter(ctx context.Context, tenantID, userID ids.UUID, at time.Time) error {
	ctx = identitytest.WithTenant(ctx, tenantID)
	return h.store.RunInTx(ctx, func(ctx context.Context) error { return h.store.RecordEntry(ctx, tenantID, userID, at) })
}

func (h harness) invite(username string) (domain.Invitation, error) {
	operator := domain.Actor{
		Subject: ids.NewV7().String(), ClientID: "platform.console", TenantID: identitytest.PlatformID, Caller: auth.CallerOperator, Channel: domain.ChannelAPI, MFA: true,
	}
	return command.NewInviteFirstAdmin(h.env.Deps).Execute(identitytest.WithTenant(context.Background(), identitytest.PlatformID),
		command.InviteFirstAdminInput{Actor: operator, TenantID: identitytest.TenantID, Username: username, Email: username + "@acme.test"})
}

// TestTheFirstEntryStaysOnTheTenant keeps the first time under the row level security of the tenant, through later
// entries and through the states the Kanri applies, and ends the invitations.
func TestTheFirstEntryStaysOnTheTenant(t *testing.T) {
	h := startHarness(t)
	ctx := identitytest.WithTenant(context.Background(), identitytest.TenantID)
	if err := command.NewProvisionTenant(h.env.Deps).Execute(context.Background(), identitytest.TenantID); err != nil {
		t.Fatal(err)
	}
	person := ids.NewV7()
	first := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	err := h.store.RunInTx(ctx, func(ctx context.Context) error {
		return h.store.SaveInitialCredential(ctx, domain.InitialCredential{
			TenantID: identitytest.TenantID, UserID: person, IssuedByTenant: identitytest.TenantID, IssuedBySubject: "admin", IssuedAt: first, ExpiresAt: first,
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{first, first.Add(time.Hour)} {
		if err = h.enter(context.Background(), identitytest.TenantID, person, at); err != nil {
			t.Fatal(err)
		}
	}
	err = h.store.RunInTx(ctx, func(ctx context.Context) error {
		tenant, lockErr := h.store.LockTenant(ctx, identitytest.TenantID)
		if lockErr != nil {
			return lockErr
		}
		tenant.Status, tenant.EnteredAt = domain.StatusSuspended, nil
		if err = h.store.SaveTenant(ctx, tenant); err != nil {
			return err
		}
		tenant.Status = domain.StatusActive
		return h.store.SaveTenant(ctx, tenant)
	})
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := h.store.GetTenant(ctx, identitytest.TenantID)
	if err != nil || tenant.EnteredAt == nil || !tenant.EnteredAt.Equal(first) {
		t.Fatalf("tenant = %+v, %v", tenant, err)
	}
	credential, err := h.store.FindInitialCredential(ctx, person)
	if err != nil || credential.EnteredAt == nil || !credential.EnteredAt.Equal(first) {
		t.Fatalf("credential = %+v, %v", credential, err)
	}
	if _, err = h.invite("caio"); !errs.HasCode(err, domain.ErrTenantEntered) {
		t.Fatalf("after the entry = %v", err)
	}
}

// TestTheFirstEntryWaitsForWhoeverHoldsTheTenant proves the lock on Postgres: an entry goes on only after the
// transaction that locked the tenant ends, and one that already committed is seen by the next lock.
func TestTheFirstEntryWaitsForWhoeverHoldsTheTenant(t *testing.T) {
	h := startHarness(t)
	ctx := identitytest.WithTenant(context.Background(), identitytest.TenantID)
	if err := command.NewProvisionTenant(h.env.Deps).Execute(context.Background(), identitytest.TenantID); err != nil {
		t.Fatal(err)
	}
	entered := make(chan error, 1)
	err := h.store.RunInTx(ctx, func(ctx context.Context) error {
		tenant, err := h.store.LockTenant(ctx, identitytest.TenantID)
		if err != nil || tenant.IsEntered() {
			t.Errorf("before the entry = %+v, %v", tenant, err)
		}
		go func() { entered <- h.enter(context.Background(), identitytest.TenantID, ids.NewV7(), time.Now()) }()
		select {
		case err := <-entered:
			t.Errorf("the entry did not wait: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = <-entered; err != nil {
		t.Fatal(err)
	}
	if _, err = h.invite("bia"); !errs.HasCode(err, domain.ErrTenantEntered) {
		t.Fatalf("after the entry = %v", err)
	}
}

// TestTheMigrationClosesTheTenantsAPersonAlreadyEntered upgrades a database whose sign-ins are only in the audit log,
// with a migration role that has no BYPASSRLS, as in an installation.
func TestTheMigrationClosesTheTenantsAPersonAlreadyEntered(t *testing.T) {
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
	admin, err := pgx.Connect(ctx, db.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(ctx) })
	const owner = "kagi_migration"
	for _, sql := range []string{"CREATE ROLE " + owner + " LOGIN PASSWORD 'migration'", "GRANT CREATE ON DATABASE kagi TO " + owner} {
		if _, err = admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	address, err := url.Parse(db.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	address.User = url.UserPassword(owner, "migration")
	ownerURL := address.String()
	before := fstest.MapFS{}
	names, err := fs.Glob(migrations.FS, "identity/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name >= entryMigration {
			continue
		}
		content, readErr := fs.ReadFile(migrations.FS, name)
		if readErr != nil {
			t.Fatal(readErr)
		}
		before[name] = &fstest.MapFile{Data: content}
	}
	migrateUp(t, ownerURL, before)

	first := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	entered, refused, empty, person := ids.NewV7(), ids.NewV7(), ids.NewV7(), ids.NewV7()
	pending := ids.NewV7()
	const schema = "kumi_identity"
	for _, tenant := range []ids.UUID{entered, refused, empty} {
		if _, err = admin.Exec(ctx, "INSERT INTO "+schema+".tenants (id, status, provisioned_at) VALUES ($1, 'active', $2)", tenant, first); err != nil {
			t.Fatal(err)
		}
	}
	for _, user := range []ids.UUID{person, pending} {
		_, err = admin.Exec(ctx, "INSERT INTO "+schema+`.initial_credentials (tenant_id, user_id, issued_by_tenant, issued_by_subject, issued_at, expires_at)
			VALUES ($1, $2, $3, 'operator', $4, $4)`, entered, user, identitytest.PlatformID, first)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range []struct {
		tenant ids.UUID
		result domain.Result
		action string
		at     time.Time
	}{
		{entered, domain.ResultSuccess, domain.ActionSignInSucceeded, first.Add(time.Hour)},
		{entered, domain.ResultSuccess, domain.ActionSignInSucceeded, first},
		{refused, domain.ResultFailure, domain.ActionSignInFailed, first},
	} {
		_, err = admin.Exec(ctx, "INSERT INTO "+schema+`.audit_log (id, tenant_id, actor_subject, action, target_type, target_id, origin_channel, result, created_at)
			VALUES ($1, $2, $3, $4, 'user', $3, 'api', $5, $6)`, ids.NewV7(), entry.tenant, person.String(), entry.action, string(entry.result), entry.at)
		if err != nil {
			t.Fatal(err)
		}
	}
	migrateUp(t, ownerURL, migrations.FS)

	pool, err := pgstore.NewPool(ctx, pgstore.Config{URL: db.AppURL, MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store := postgres.NewStore(pgstore.NewDB(pool, pgstore.WithSchema(baseSchema, migrate.Groups[0])))
	for tenantID, want := range map[ids.UUID]bool{entered: true, refused: false, empty: false} {
		tenant, readErr := store.GetTenant(identitytest.WithTenant(ctx, tenantID), tenantID)
		if readErr != nil || tenant.IsEntered() != want || (want && !tenant.EnteredAt.Equal(first)) {
			t.Errorf("tenant %s = %+v, %v, want entered %v", tenantID, tenant, readErr, want)
		}
	}
	for userID, want := range map[ids.UUID]bool{person: true, pending: false} {
		credential, readErr := store.FindInitialCredential(identitytest.WithTenant(ctx, entered), userID)
		if readErr != nil || (credential.EnteredAt != nil) != want {
			t.Errorf("credential of %s = %+v, %v, want entered %v", userID, credential, readErr, want)
		}
	}
	var unforced int
	err = admin.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relnamespace = 'kumi_identity'::regnamespace
		AND relname IN ('audit_log', 'initial_credentials') AND NOT (relrowsecurity AND relforcerowsecurity)`).Scan(&unforced)
	if err != nil || unforced != 0 {
		t.Fatalf("tables left without a forced row level security = %d, %v", unforced, err)
	}
}

func migrateUp(t *testing.T, databaseURL string, source fs.FS) {
	t.Helper()
	migrator, err := migrate.New(slog.New(slog.DiscardHandler), migrate.Options{
		DatabaseURL: databaseURL, AppRole: pgtest.AppRole, Source: source, BaseSchemas: []string{baseSchema},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = migrator.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
}
