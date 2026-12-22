-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- When a person first entered the tenant, by password or by SSO, and when the person of each credential did. The
-- platform onboards people into a tenant only while nobody entered it (ADR 42 section 5), so the first is never
-- cleared, whatever becomes of that person.
ALTER TABLE tenants ADD COLUMN entered_at timestamptz;
ALTER TABLE initial_credentials ADD COLUMN entered_at timestamptz;

-- The audit log has the sign-ins from before the columns. The owner reads the rows of every tenant only while the
-- table does not force the row level security, which this transaction puts back.
ALTER TABLE audit_log NO FORCE ROW LEVEL SECURITY;
ALTER TABLE initial_credentials NO FORCE ROW LEVEL SECURITY;
UPDATE tenants SET entered_at = entry.first_at
FROM (
    SELECT tenant_id, min(created_at) AS first_at FROM audit_log
    WHERE action = 'signin.succeeded' AND result = 'success' GROUP BY tenant_id
) AS entry
WHERE tenants.id = entry.tenant_id;
UPDATE initial_credentials SET entered_at = entry.first_at
FROM (
    SELECT tenant_id, target_id, min(created_at) AS first_at FROM audit_log
    WHERE action = 'signin.succeeded' AND result = 'success' GROUP BY tenant_id, target_id
) AS entry
WHERE initial_credentials.tenant_id = entry.tenant_id AND initial_credentials.user_id::text = entry.target_id;
ALTER TABLE initial_credentials FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;

-- +goose Down
ALTER TABLE initial_credentials DROP COLUMN entered_at;
ALTER TABLE tenants DROP COLUMN entered_at;
