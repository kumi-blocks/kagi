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

const tenantColumns = "id, status, products, version, provisioned_at, closed_at, purged_at, entered_at"

func (s *Store) GetTenant(ctx context.Context, id ids.UUID) (domain.Tenant, error) {
	return s.readTenant(ctx, "get_tenant", "SELECT "+tenantColumns+" FROM tenants WHERE id = $1", id)
}

func (s *Store) LockTenant(ctx context.Context, id ids.UUID) (domain.Tenant, error) {
	return s.readTenant(ctx, "lock_tenant", "SELECT "+tenantColumns+" FROM tenants WHERE id = $1 FOR UPDATE", id)
}

func (s *Store) SaveTenant(ctx context.Context, tenant domain.Tenant) error {
	return s.runOperation(ctx, "save_tenant", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO tenants (id, status, products, version, provisioned_at, closed_at, purged_at)
			 VALUES ($1, $2, coalesce($3::text[], '{}'), $4, $5, $6, $7)
			 ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status, products = EXCLUDED.products, version = EXCLUDED.version,
			   provisioned_at = EXCLUDED.provisioned_at, closed_at = EXCLUDED.closed_at, purged_at = EXCLUDED.purged_at, updated_at = now()`,
			tenant.ID, string(tenant.Status), tenant.Products, tenant.Version, tenant.ProvisionedAt, tenant.ClosedAt, tenant.PurgedAt)
		return err
	})
}

func (s *Store) RecordEntry(ctx context.Context, tenantID, userID ids.UUID, at time.Time) error {
	return s.runOperation(ctx, "record_entry", func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE tenants SET entered_at = $2, updated_at = now() WHERE id = $1 AND entered_at IS NULL", tenantID, at); err != nil {
			return err
		}
		_, err := tx.Exec(ctx,
			`UPDATE initial_credentials SET entered_at = $3, updated_at = now()
			 WHERE tenant_id = $1 AND user_id = $2 AND entered_at IS NULL`, tenantID, userID, at)
		return err
	})
}

func (s *Store) ListProvisionedTenants(ctx context.Context, after ids.UUID, limit int) ([]domain.Tenant, error) {
	var result []domain.Tenant
	err := s.runOperation(ctx, "list_provisioned_tenants", func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			"SELECT "+tenantColumns+" FROM tenants WHERE provisioned_at IS NOT NULL AND id > $1 ORDER BY id LIMIT $2", after, limit)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Tenant, error) { return scanTenant(row) })
		return err
	})
	return result, err
}

func (s *Store) ListPurgeableTenants(ctx context.Context, closedBefore time.Time, limit int) ([]domain.Tenant, error) {
	var result []domain.Tenant
	err := s.runOperation(ctx, "list_purgeable_tenants", func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			"SELECT "+tenantColumns+` FROM tenants WHERE status = 'closed' AND purged_at IS NULL AND closed_at < $1
			 ORDER BY closed_at LIMIT $2`, closedBefore, limit)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Tenant, error) { return scanTenant(row) })
		return err
	})
	return result, err
}

func (s *Store) readTenant(ctx context.Context, operation, statement string, id ids.UUID) (domain.Tenant, error) {
	var tenant domain.Tenant
	err := s.runOperation(ctx, operation, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		tenant, err = scanTenant(tx.QueryRow(ctx, statement, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.Newf(errs.NotFound, "tenant %s not found", id)
		}
		return err
	})
	return tenant, err
}

func scanTenant(row pgx.Row) (domain.Tenant, error) {
	var t domain.Tenant
	var status string
	err := row.Scan(&t.ID, &status, &t.Products, &t.Version, &t.ProvisionedAt, &t.ClosedAt, &t.PurgedAt, &t.EnteredAt)
	t.Status = domain.Status(status)
	return t, err
}

const auditColumns = `id, tenant_id, actor_subject, coalesce(actor_client_id, ''), action, target_type, target_id,
	origin_channel, coalesce(origin_ip, ''), result, coalesce(error_code, ''), created_at`

func (s *Store) RecordAudit(ctx context.Context, e domain.AuditEntry) error {
	return s.runOperation(ctx, "record_audit", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO audit_log (id, tenant_id, actor_subject, actor_client_id, action, target_type, target_id,
			   origin_channel, origin_ip, result, error_code, created_at)
			 VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8, NULLIF($9, ''), $10, NULLIF($11, ''), $12)`,
			e.ID, e.TenantID, e.Actor.Subject, e.Actor.ClientID, e.Action, string(e.TargetType), e.TargetID,
			string(e.Actor.Channel), e.Actor.IP, string(e.Result), e.ErrorCode, e.CreatedAt)
		if err != nil {
			return err
		}
		return writeAuditFact(ctx, tx, e)
	})
}

// ListAudit relies on RLS for the tenant; ids are UUIDv7, so id order is time order.
func (s *Store) ListAudit(ctx context.Context, req page.Request) ([]domain.AuditEntry, error) {
	var result []domain.AuditEntry
	err := s.runOperation(ctx, "list_audit", func(ctx context.Context, tx pgx.Tx) error {
		var after any
		if req.After != nil {
			after = req.After.ID
		}
		rows, err := tx.Query(ctx,
			"SELECT "+auditColumns+" FROM audit_log WHERE ($1::uuid IS NULL OR id < $1) ORDER BY id DESC LIMIT $2",
			after, req.FetchLimit())
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.AuditEntry, error) {
			var e domain.AuditEntry
			var target, channel, result string
			scanErr := row.Scan(&e.ID, &e.TenantID, &e.Actor.Subject, &e.Actor.ClientID, &e.Action, &target, &e.TargetID,
				&channel, &e.Actor.IP, &result, &e.ErrorCode, &e.CreatedAt)
			e.TargetType, e.Actor.Channel, e.Result = domain.TargetType(target), domain.Channel(channel), domain.Result(result)
			return e, scanErr
		})
		return err
	})
	return result, err
}

func (s *Store) LockSigningRing(ctx context.Context, ring string) error {
	return s.runOperation(ctx, "lock_signing_ring", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('kagi.signing_ring.' || $1, 0))", ring)
		return err
	})
}

func (s *Store) FindSigningKey(ctx context.Context, ring, kid string) (domain.SigningKeyState, bool, error) {
	var state domain.SigningKeyState
	found := false
	err := s.runOperation(ctx, "find_signing_key", func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT ring, kid, published_at, activated_at FROM signing_keys WHERE ring = $1 AND kid = $2", ring, kid).
			Scan(&state.Ring, &state.KID, &state.PublishedAt, &state.ActivatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return state, found, err
}

func (s *Store) SaveSigningKey(ctx context.Context, state domain.SigningKeyState) error {
	return s.runOperation(ctx, "save_signing_key", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO signing_keys (ring, kid, published_at, activated_at) VALUES ($1, $2, $3, $4)
			 ON CONFLICT (ring, kid) DO UPDATE SET published_at = EXCLUDED.published_at, activated_at = EXCLUDED.activated_at`,
			state.Ring, state.KID, state.PublishedAt, state.ActivatedAt)
		return err
	})
}

func (s *Store) ListSigningKeys(ctx context.Context, ring string) ([]domain.SigningKeyState, error) {
	var states []domain.SigningKeyState
	err := s.runOperation(ctx, "list_signing_keys", func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT ring, kid, published_at, activated_at FROM signing_keys WHERE ring = $1 ORDER BY published_at", ring)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var state domain.SigningKeyState
			if err := rows.Scan(&state.Ring, &state.KID, &state.PublishedAt, &state.ActivatedAt); err != nil {
				return err
			}
			states = append(states, state)
		}
		return rows.Err()
	})
	return states, err
}
