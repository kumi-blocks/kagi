package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const (
	invitationColumns = "id, tenant_id, username, display_name, email, requested_by, requested_at, token_hash, sent_by, sent_at, expires_at, accepted_at, cancelled_at"
	invitationFields  = "id, tenant_id, username, display_name, email, requested_by, requested_at, token_hash, coalesce(sent_by, ''), sent_at, expires_at, accepted_at, cancelled_at"
)

func (s *Store) SaveInvitation(ctx context.Context, i domain.Invitation) error {
	return s.runOperation(ctx, "save_invitation", func(ctx context.Context, tx pgx.Tx) error {
		var sentAt *time.Time
		if i.IsSent() {
			sentAt = &i.SentAt
		}
		_, err := tx.Exec(ctx,
			"INSERT INTO invitations ("+invitationColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), $10, $11, $12, $13)
			 ON CONFLICT (id) DO UPDATE SET token_hash = EXCLUDED.token_hash, sent_by = EXCLUDED.sent_by, sent_at = EXCLUDED.sent_at,
			   expires_at = EXCLUDED.expires_at, accepted_at = EXCLUDED.accepted_at, cancelled_at = EXCLUDED.cancelled_at, updated_at = now()`,
			i.ID, i.TenantID, i.Username, i.DisplayName, i.Email, i.RequestedBy, i.RequestedAt, i.TokenHash, i.SentBy, sentAt, i.ExpiresAt, i.AcceptedAt, i.CancelledAt)
		return err
	})
}

// FindInvitation relies on RLS for the tenant.
func (s *Store) FindInvitation(ctx context.Context, id ids.UUID) (domain.Invitation, error) {
	return s.queryInvitation(ctx, "find_invitation", "SELECT "+invitationFields+" FROM invitations WHERE id = $1", id)
}

// FindCurrentInvitation relies on RLS for the tenant.
func (s *Store) FindCurrentInvitation(ctx context.Context) (domain.Invitation, error) {
	return s.queryInvitation(ctx, "find_current_invitation", "SELECT "+invitationFields+" FROM invitations WHERE cancelled_at IS NULL")
}

// FindInvitationByToken reads through find_invitation_by_token, which sees the row of the token in any tenant.
func (s *Store) FindInvitationByToken(ctx context.Context, tokenHash []byte) (domain.Invitation, error) {
	return s.queryInvitation(ctx, "find_invitation_by_token", "SELECT "+invitationFields+" FROM find_invitation_by_token($1)", tokenHash)
}

func (s *Store) queryInvitation(ctx context.Context, operation, sql string, args ...any) (domain.Invitation, error) {
	var invitation domain.Invitation
	err := s.runOperation(ctx, operation, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		invitation, err = scanInvitation(tx.QueryRow(ctx, sql, args...))
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.New(errs.NotFound, "invitation not found")
		}
		return err
	})
	return invitation, err
}

// ListInvitations relies on RLS for the tenant; the ids are UUIDv7, so id order is creation order.
func (s *Store) ListInvitations(ctx context.Context, req page.Request) ([]domain.Invitation, error) {
	var result []domain.Invitation
	err := s.runOperation(ctx, "list_invitations", func(ctx context.Context, tx pgx.Tx) error {
		var after any
		if req.After != nil {
			after = req.After.ID
		}
		rows, err := tx.Query(ctx,
			"SELECT "+invitationFields+" FROM invitations WHERE ($1::uuid IS NULL OR id < $1) ORDER BY id DESC LIMIT $2", after, req.FetchLimit())
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Invitation, error) { return scanInvitation(row) })
		return err
	})
	return result, err
}

func scanInvitation(row pgx.Row) (domain.Invitation, error) {
	var i domain.Invitation
	var sentAt *time.Time
	err := row.Scan(&i.ID, &i.TenantID, &i.Username, &i.DisplayName, &i.Email, &i.RequestedBy, &i.RequestedAt, &i.TokenHash, &i.SentBy, &sentAt, &i.ExpiresAt, &i.AcceptedAt, &i.CancelledAt)
	if sentAt != nil {
		i.SentAt = *sentAt
	}
	return i, err
}
