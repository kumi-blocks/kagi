-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- When a tenant was closed and when Kagi purged what it keeps of it outside the database: the rest of a closed tenant
-- goes 90 days after the closing (ADR 33, answer 2).
ALTER TABLE tenants ADD COLUMN closed_at timestamptz;
ALTER TABLE tenants ADD COLUMN purged_at timestamptz;
UPDATE tenants SET closed_at = updated_at WHERE status = 'closed';
CREATE INDEX tenants_purge_idx ON tenants (closed_at) WHERE status = 'closed' AND purged_at IS NULL;

-- +goose Down
DROP INDEX tenants_purge_idx;
ALTER TABLE tenants DROP COLUMN purged_at;
ALTER TABLE tenants DROP COLUMN closed_at;
