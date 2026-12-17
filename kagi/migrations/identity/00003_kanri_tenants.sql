-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The tenants come from the Kanri through PUT /v1/tenants/{id} (ADR 21): its four statuses, the products the tenant
-- contracted and version, the Kanri version of that state, so an older state never undoes a newer one.
ALTER TABLE tenants DROP CONSTRAINT tenants_status_check;
ALTER TABLE tenants ADD CONSTRAINT tenants_status_check
    CHECK (status IN ('provisioning', 'active', 'suspended', 'closed')) NOT VALID;
ALTER TABLE tenants VALIDATE CONSTRAINT tenants_status_check;
ALTER TABLE tenants ADD COLUMN products text[] NOT NULL DEFAULT '{}';
ALTER TABLE tenants RENAME COLUMN status_version TO version;

-- +goose Down
ALTER TABLE tenants RENAME COLUMN version TO status_version;
ALTER TABLE tenants DROP COLUMN products;
UPDATE tenants SET status = 'suspended' WHERE status IN ('provisioning', 'closed');
ALTER TABLE tenants DROP CONSTRAINT tenants_status_check;
ALTER TABLE tenants ADD CONSTRAINT tenants_status_check CHECK (status IN ('active', 'suspended'));
