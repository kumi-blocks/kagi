package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const operatorColumns = `user_id, tenant_id, profiles, scopes, granted_by, confirmed_by, confirmed_at, confirmed_alone,
	request_id, request_profiles, request_scopes, requested_by, requested_at, request_expires_at`

func (s *Store) LockOperators(ctx context.Context) error {
	return s.runOperation(ctx, "lock_operators", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('kagi.operators', 0))")
		return err
	})
}

// FindOperatorAccess relies on RLS for the tenant.
func (s *Store) FindOperatorAccess(ctx context.Context, userID ids.UUID) (domain.OperatorAccess, error) {
	return s.queryOperatorAccess(ctx, "find_operator_access", "SELECT "+operatorColumns+" FROM operator_access WHERE user_id = $1", userID)
}

// FindOperatorRequest relies on RLS for the tenant.
func (s *Store) FindOperatorRequest(ctx context.Context, requestID ids.UUID) (domain.OperatorAccess, error) {
	return s.queryOperatorAccess(ctx, "find_operator_request", "SELECT "+operatorColumns+" FROM operator_access WHERE request_id = $1", requestID)
}

func (s *Store) queryOperatorAccess(ctx context.Context, operation, sql string, id ids.UUID) (domain.OperatorAccess, error) {
	var access domain.OperatorAccess
	err := s.runOperation(ctx, operation, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		access, err = scanOperatorAccess(tx.QueryRow(ctx, sql, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.New(errs.NotFound, "operator request not found")
		}
		return err
	})
	return access, err
}

// ListOperatorAccess relies on RLS for the tenant.
func (s *Store) ListOperatorAccess(ctx context.Context) ([]domain.OperatorAccess, error) {
	var result []domain.OperatorAccess
	err := s.runOperation(ctx, "list_operator_access", func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+operatorColumns+" FROM operator_access ORDER BY user_id")
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.OperatorAccess, error) { return scanOperatorAccess(row) })
		return err
	})
	return result, err
}

func (s *Store) SaveOperatorAccess(ctx context.Context, a domain.OperatorAccess) error {
	return s.runOperation(ctx, "save_operator_access", func(ctx context.Context, tx pgx.Tx) error {
		var request domain.OperatorRequest
		var requestID *ids.UUID
		var requestedAt, expiresAt *time.Time
		if a.Request != nil {
			request = *a.Request
			requestID, requestedAt, expiresAt = &request.ID, &request.RequestedAt, &request.ExpiresAt
		}
		_, err := tx.Exec(ctx,
			"INSERT INTO operator_access ("+operatorColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
			 ON CONFLICT (user_id) DO UPDATE SET profiles = EXCLUDED.profiles, scopes = EXCLUDED.scopes, granted_by = EXCLUDED.granted_by,
			   confirmed_by = EXCLUDED.confirmed_by, confirmed_at = EXCLUDED.confirmed_at, confirmed_alone = EXCLUDED.confirmed_alone,
			   request_id = EXCLUDED.request_id, request_profiles = EXCLUDED.request_profiles, request_scopes = EXCLUDED.request_scopes,
			   requested_by = EXCLUDED.requested_by, requested_at = EXCLUDED.requested_at, request_expires_at = EXCLUDED.request_expires_at,
			   updated_at = now()`,
			a.UserID, a.TenantID, toTextArray(a.Confirmed.Profiles), toTextArray(a.Confirmed.Scopes), toTextArray(a.GrantedBy), a.ConfirmedBy, a.ConfirmedAt, a.Alone,
			requestID, toTextArray(request.Grant.Profiles), toTextArray(request.Grant.Scopes), toTextArray(request.RequestedBy), requestedAt, expiresAt)
		return err
	})
}

func scanOperatorAccess(row pgx.Row) (domain.OperatorAccess, error) {
	var a domain.OperatorAccess
	var request domain.OperatorRequest
	var requestID *ids.UUID
	var requestedAt, expiresAt *time.Time
	err := row.Scan(&a.UserID, &a.TenantID, &a.Confirmed.Profiles, &a.Confirmed.Scopes, &a.GrantedBy, &a.ConfirmedBy, &a.ConfirmedAt, &a.Alone,
		&requestID, &request.Grant.Profiles, &request.Grant.Scopes, &request.RequestedBy, &requestedAt, &expiresAt)
	if err == nil && requestID != nil && requestedAt != nil && expiresAt != nil {
		request.ID, request.RequestedAt, request.ExpiresAt = *requestID, *requestedAt, *expiresAt
		a.Request = &request
	}
	return a, err
}

// toTextArray makes an empty array of nil, which the columns do not take.
func toTextArray(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
