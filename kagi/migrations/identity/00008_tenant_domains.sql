-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The email domains a tenant claims and proves through a DNS TXT record (ADR 34 point 6). Many tenants may claim a
-- domain; the unique partial index gives it to the first that verifies it.
CREATE TABLE tenant_domains (
    tenant_id       uuid        NOT NULL,
    domain          text        NOT NULL CHECK (domain = lower(domain)),
    token           text        NOT NULL,
    status          text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'lost')),
    failed_checks   int         NOT NULL DEFAULT 0 CHECK (failed_checks >= 0),
    verified_at     timestamptz,
    last_checked_at timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, domain)
);

CREATE UNIQUE INDEX tenant_domains_verified_idx ON tenant_domains (domain) WHERE status = 'verified';

ALTER TABLE tenant_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_domains FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_domains_tenant ON tenant_domains
    USING (tenant_id = current_setting('kumi.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('kumi.tenant_id', true)::uuid);

ALTER TABLE audit_log DROP CONSTRAINT audit_log_target_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_target_type_check
    CHECK (target_type IN ('tenant', 'user', 'app', 'identity_provider', 'signing_key', 'messaging_provider', 'login_settings', 'profile', 'domain')) NOT VALID;
ALTER TABLE audit_log VALIDATE CONSTRAINT audit_log_target_type_check;

-- +goose Down
ALTER TABLE audit_log DROP CONSTRAINT audit_log_target_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_target_type_check
    CHECK (target_type IN ('tenant', 'user', 'app', 'identity_provider', 'signing_key', 'messaging_provider', 'login_settings', 'profile'));
DROP TABLE tenant_domains;
