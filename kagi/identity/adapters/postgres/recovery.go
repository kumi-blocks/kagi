package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const recoveryColumns = "id, tenant_id, token_hash, requested_by, requested_at, usable_at, expires_at, cancelled_by, cancelled_at, accepted_at"

// FindRecoveryContact relies on RLS for the tenant.
func (s *Store) FindRecoveryContact(ctx context.Context) (domain.RecoveryContact, error) {
	var contact domain.RecoveryContact
	err := s.runOperation(ctx, "find_recovery_contact", func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT tenant_id, email, set_by, set_at FROM recovery_contacts").Scan(&contact.TenantID, &contact.Email, &contact.SetBy, &contact.SetAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.New(errs.NotFound, "the tenant has no recovery contact")
		}
		return err
	})
	return contact, err
}

func (s *Store) SaveRecoveryContact(ctx context.Context, c domain.RecoveryContact) error {
	return s.runOperation(ctx, "save_recovery_contact", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO recovery_contacts (tenant_id, email, set_by, set_at) VALUES ($1, $2, $3, $4)
			 ON CONFLICT (tenant_id) DO UPDATE SET email = EXCLUDED.email, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at, updated_at = now()`,
			c.TenantID, c.Email, c.SetBy, c.SetAt)
		return err
	})
}

// DeleteRecoveryContact relies on RLS for the tenant.
func (s *Store) DeleteRecoveryContact(ctx context.Context) error {
	return s.runOperation(ctx, "delete_recovery_contact", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM recovery_contacts")
		return err
	})
}

// FindLastRecovery relies on RLS for the tenant; the ids are UUIDv7, so id order is creation order.
func (s *Store) FindLastRecovery(ctx context.Context) (domain.Recovery, error) {
	return s.queryRecovery(ctx, "find_last_recovery", "SELECT "+recoveryColumns+" FROM recoveries ORDER BY id DESC LIMIT 1")
}

// FindRecoveryByToken reads through find_recovery_by_token, which sees the row of the token in any tenant.
func (s *Store) FindRecoveryByToken(ctx context.Context, tokenHash []byte) (domain.Recovery, error) {
	return s.queryRecovery(ctx, "find_recovery_by_token", "SELECT "+recoveryColumns+" FROM find_recovery_by_token($1)", tokenHash)
}

func (s *Store) SaveRecovery(ctx context.Context, r domain.Recovery) error {
	return s.runOperation(ctx, "save_recovery", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			"INSERT INTO recoveries ("+recoveryColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			 ON CONFLICT (id) DO UPDATE SET cancelled_by = EXCLUDED.cancelled_by, cancelled_at = EXCLUDED.cancelled_at,
			   accepted_at = EXCLUDED.accepted_at, updated_at = now()`,
			r.ID, r.TenantID, r.TokenHash, r.RequestedBy, r.RequestedAt, r.UsableAt, r.ExpiresAt, r.CancelledBy, r.CancelledAt, r.AcceptedAt)
		return err
	})
}

func (s *Store) queryRecovery(ctx context.Context, operation, sql string, args ...any) (domain.Recovery, error) {
	var r domain.Recovery
	err := s.runOperation(ctx, operation, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, sql, args...).
			Scan(&r.ID, &r.TenantID, &r.TokenHash, &r.RequestedBy, &r.RequestedAt, &r.UsableAt, &r.ExpiresAt, &r.CancelledBy, &r.CancelledAt, &r.AcceptedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.New(errs.NotFound, "recovery not found")
		}
		return err
	})
	return r, err
}
