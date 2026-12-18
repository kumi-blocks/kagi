package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func (s *Store) SavePasswordReset(ctx context.Context, r domain.PasswordReset) error {
	return s.runOperation(ctx, "save_password_reset", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO password_resets (token_hash, tenant_id, user_id, client_ip, expires_at) VALUES ($1, $2, $3, $4::inet, $5)
			 ON CONFLICT (user_id) DO UPDATE SET token_hash = EXCLUDED.token_hash, tenant_id = EXCLUDED.tenant_id,
			     client_ip = EXCLUDED.client_ip, created_at = now(), expires_at = EXCLUDED.expires_at`,
			r.TokenHash, r.TenantID, r.UserID, r.ClientIP, r.ExpiresAt)
		return err
	})
}

func (s *Store) FindPasswordReset(ctx context.Context, tokenHash []byte, now time.Time) (domain.PasswordReset, error) {
	var r domain.PasswordReset
	err := s.runOperation(ctx, "find_password_reset", func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`SELECT token_hash, tenant_id, user_id, host(client_ip), expires_at FROM password_resets
			 WHERE token_hash = $1 AND expires_at > $2 FOR UPDATE`, tokenHash, now).
			Scan(&r.TokenHash, &r.TenantID, &r.UserID, &r.ClientIP, &r.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.New(errs.NotFound, "reset link not found or expired")
		}
		return err
	})
	return r, err
}

func (s *Store) DeletePasswordReset(ctx context.Context, tokenHash []byte) error {
	return s.runOperation(ctx, "delete_password_reset", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM password_resets WHERE token_hash = $1", tokenHash)
		return err
	})
}
