package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const initialCredentialColumns = "tenant_id, user_id, issued_by_tenant, issued_by_subject, issued_at, expires_at, cancelled_at, entered_at"

func (s *Store) SaveInitialCredential(ctx context.Context, c domain.InitialCredential) error {
	return s.runOperation(ctx, "save_initial_credential", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO initial_credentials (tenant_id, user_id, issued_by_tenant, issued_by_subject, issued_at, expires_at, cancelled_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7)
			 ON CONFLICT (tenant_id, user_id) DO UPDATE SET issued_by_subject = EXCLUDED.issued_by_subject,
			   issued_at = EXCLUDED.issued_at, expires_at = EXCLUDED.expires_at, cancelled_at = EXCLUDED.cancelled_at, updated_at = now()`,
			c.TenantID, c.UserID, c.IssuedByTenant, c.IssuedBySubject, c.IssuedAt, c.ExpiresAt, c.CancelledAt)
		return err
	})
}

// FindInitialCredential relies on RLS for the tenant.
func (s *Store) FindInitialCredential(ctx context.Context, userID ids.UUID) (domain.InitialCredential, error) {
	var credential domain.InitialCredential
	err := s.runOperation(ctx, "find_initial_credential", func(ctx context.Context, tx pgx.Tx) error {
		var err error
		credential, err = scanInitialCredential(tx.QueryRow(ctx, "SELECT "+initialCredentialColumns+" FROM initial_credentials WHERE user_id = $1", userID))
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.Newf(errs.NotFound, "onboarding of user %s not found", userID)
		}
		return err
	})
	return credential, err
}

// ListInitialCredentials relies on RLS for the tenant; user ids are UUIDv7, so id order is creation order.
func (s *Store) ListInitialCredentials(ctx context.Context, issuedBy ids.UUID, req page.Request) ([]domain.InitialCredential, error) {
	var result []domain.InitialCredential
	err := s.runOperation(ctx, "list_initial_credentials", func(ctx context.Context, tx pgx.Tx) error {
		var after any
		if req.After != nil {
			after = req.After.ID
		}
		rows, err := tx.Query(ctx,
			"SELECT "+initialCredentialColumns+` FROM initial_credentials
			 WHERE issued_by_tenant = $1 AND ($2::uuid IS NULL OR user_id < $2) ORDER BY user_id DESC LIMIT $3`,
			issuedBy, after, req.FetchLimit())
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.InitialCredential, error) { return scanInitialCredential(row) })
		return err
	})
	return result, err
}

func scanInitialCredential(row pgx.Row) (domain.InitialCredential, error) {
	var c domain.InitialCredential
	err := row.Scan(&c.TenantID, &c.UserID, &c.IssuedByTenant, &c.IssuedBySubject, &c.IssuedAt, &c.ExpiresAt, &c.CancelledAt, &c.EnteredAt)
	return c, err
}
