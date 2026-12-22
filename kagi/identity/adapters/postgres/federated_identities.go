package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

var _ domain.FederatedIdentityRepository = (*Store)(nil)

const federatedIdentityColumns = "tenant_id, user_id, provider_name, issuer, subject, email_at_link, last_email, linked_at, last_seen_at"

// FindFederatedIdentity relies on RLS for the tenant: a subject linked in another tenant is not found.
func (s *Store) FindFederatedIdentity(ctx context.Context, issuer, subject string) (domain.FederatedIdentity, error) {
	var found domain.FederatedIdentity
	err := s.runOperation(ctx, "find_federated_identity", func(ctx context.Context, tx pgx.Tx) error {
		var err error
		found, err = scanFederatedIdentity(tx.QueryRow(ctx,
			"SELECT "+federatedIdentityColumns+" FROM federated_identities WHERE issuer = $1 AND subject = $2", issuer, subject))
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.New(errs.NotFound, "the subject is not linked")
		}
		return err
	})
	return found, err
}

func (s *Store) AddFederatedIdentity(ctx context.Context, fi domain.FederatedIdentity) error {
	return s.runOperation(ctx, "add_federated_identity", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			"INSERT INTO federated_identities ("+federatedIdentityColumns+") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
			fi.TenantID, fi.UserID, fi.ProviderName, fi.Issuer, fi.Subject, fi.EmailAtLink, fi.LastEmail, fi.LinkedAt, fi.LastSeenAt)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
			return errs.New(errs.Conflict, "the subject or the person is already linked")
		}
		return err
	})
}

// SaveFederatedIdentitySeen relies on RLS for the tenant.
func (s *Store) SaveFederatedIdentitySeen(ctx context.Context, fi domain.FederatedIdentity) error {
	return s.runOperation(ctx, "save_federated_identity_seen", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE federated_identities SET last_email = $3, last_seen_at = $4 WHERE issuer = $1 AND subject = $2",
			fi.Issuer, fi.Subject, fi.LastEmail, fi.LastSeenAt)
		return err
	})
}

// ListFederatedIdentities relies on RLS for the tenant.
func (s *Store) ListFederatedIdentities(ctx context.Context, userID ids.UUID) ([]domain.FederatedIdentity, error) {
	var result []domain.FederatedIdentity
	err := s.runOperation(ctx, "list_federated_identities", func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+federatedIdentityColumns+" FROM federated_identities WHERE user_id = $1 ORDER BY provider_name", userID)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.FederatedIdentity, error) { return scanFederatedIdentity(row) })
		return err
	})
	return result, err
}

// ListFederatedUsers relies on RLS for the tenant.
func (s *Store) ListFederatedUsers(ctx context.Context, userIDs []ids.UUID) ([]ids.UUID, error) {
	var result []ids.UUID
	err := s.runOperation(ctx, "list_federated_users", func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT DISTINCT user_id FROM federated_identities WHERE user_id = ANY($1)", userIDs)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, pgx.RowTo[ids.UUID])
		return err
	})
	return result, err
}

// DeleteFederatedIdentity relies on RLS for the tenant.
func (s *Store) DeleteFederatedIdentity(ctx context.Context, userID ids.UUID, providerName string) error {
	return s.runOperation(ctx, "delete_federated_identity", func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM federated_identities WHERE user_id = $1 AND provider_name = $2", userID, providerName)
		if err == nil && tag.RowsAffected() == 0 {
			return errs.Newf(errs.NotFound, "the person has no link of %s", providerName)
		}
		return err
	})
}

// DeleteProviderFederatedIdentities relies on RLS for the tenant.
func (s *Store) DeleteProviderFederatedIdentities(ctx context.Context, providerName string) (int, error) {
	deleted := 0
	err := s.runOperation(ctx, "delete_provider_federated_identities", func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM federated_identities WHERE provider_name = $1", providerName)
		deleted = int(tag.RowsAffected())
		return err
	})
	return deleted, err
}

func scanFederatedIdentity(row pgx.Row) (domain.FederatedIdentity, error) {
	var fi domain.FederatedIdentity
	err := row.Scan(&fi.TenantID, &fi.UserID, &fi.ProviderName, &fi.Issuer, &fi.Subject, &fi.EmailAtLink, &fi.LastEmail, &fi.LinkedAt, &fi.LastSeenAt)
	return fi, err
}
