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

var _ domain.DomainRepository = (*Store)(nil)

const (
	tenantDomainColumns = "tenant_id, domain, token, status, failed_checks, verified_at, last_checked_at, created_at"
	uniqueViolation     = "23505"
	verifiedDomainIndex = "tenant_domains_verified_idx"
)

// ListTenantDomains relies on RLS for the tenant.
func (s *Store) ListTenantDomains(ctx context.Context) ([]domain.TenantDomain, error) {
	var result []domain.TenantDomain
	err := s.runOperation(ctx, "list_tenant_domains", func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+tenantDomainColumns+" FROM tenant_domains ORDER BY domain")
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.TenantDomain, error) { return scanTenantDomain(row) })
		return err
	})
	return result, err
}

// FindTenantDomain relies on RLS for the tenant.
func (s *Store) FindTenantDomain(ctx context.Context, name string) (domain.TenantDomain, error) {
	var found domain.TenantDomain
	err := s.runOperation(ctx, "find_tenant_domain", func(ctx context.Context, tx pgx.Tx) error {
		var err error
		found, err = scanTenantDomain(tx.QueryRow(ctx, "SELECT "+tenantDomainColumns+" FROM tenant_domains WHERE domain = $1", name))
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.Newf(errs.NotFound, "domain %s not found", name)
		}
		return err
	})
	return found, err
}

func (s *Store) AddTenantDomain(ctx context.Context, d domain.TenantDomain) error {
	return s.runOperation(ctx, "add_tenant_domain", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			"INSERT INTO tenant_domains ("+tenantDomainColumns+") VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
			d.TenantID, d.Domain, d.Token, string(d.Status), d.FailedChecks, d.VerifiedAt, d.LastCheckedAt, d.CreatedAt)
		return translateDomainError(err, d.Domain)
	})
}

// SaveTenantDomain relies on RLS for the tenant; the token and the claim's date never change.
func (s *Store) SaveTenantDomain(ctx context.Context, d domain.TenantDomain) error {
	return s.runOperation(ctx, "save_tenant_domain", func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE tenant_domains SET status = $2, failed_checks = $3, verified_at = $4, last_checked_at = $5, updated_at = now()
			 WHERE domain = $1`,
			d.Domain, string(d.Status), d.FailedChecks, d.VerifiedAt, d.LastCheckedAt)
		if err != nil {
			return translateDomainError(err, d.Domain)
		}
		if tag.RowsAffected() == 0 {
			return errs.Newf(errs.NotFound, "domain %s not found", d.Domain)
		}
		return nil
	})
}

// DeleteTenantDomain relies on RLS for the tenant.
func (s *Store) DeleteTenantDomain(ctx context.Context, name string) error {
	return s.runOperation(ctx, "delete_tenant_domain", func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM tenant_domains WHERE domain = $1", name)
		if err == nil && tag.RowsAffected() == 0 {
			return errs.Newf(errs.NotFound, "domain %s not found", name)
		}
		return err
	})
}

// FindVerifiedDomainTenant reads through find_verified_domain_tenant, which sees the verified domains of every tenant.
func (s *Store) FindVerifiedDomainTenant(ctx context.Context, name string) (ids.UUID, error) {
	var tenantID *ids.UUID
	err := s.runOperation(ctx, "find_verified_domain_tenant", func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT find_verified_domain_tenant($1)", name).Scan(&tenantID)
	})
	if err != nil {
		return ids.Nil, err
	}
	if tenantID == nil {
		return ids.Nil, errs.Newf(errs.NotFound, "no tenant verified %s", name)
	}
	return *tenantID, nil
}

func translateDomainError(err error, name string) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != uniqueViolation {
		return err
	}
	if pgErr.ConstraintName == verifiedDomainIndex {
		return errs.Newf(domain.ErrDomainTaken, "another tenant verified %s", name)
	}
	return errs.Newf(errs.Conflict, "the tenant already claimed %s", name)
}

func scanTenantDomain(row pgx.Row) (domain.TenantDomain, error) {
	var d domain.TenantDomain
	var status string
	err := row.Scan(&d.TenantID, &d.Domain, &d.Token, &status, &d.FailedChecks, &d.VerifiedAt, &d.LastCheckedAt, &d.CreatedAt)
	d.Status = domain.DomainStatus(status)
	return d, err
}
