-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The login settings and the messaging providers of a tenant are audited too (ADR 14).
ALTER TABLE audit_log DROP CONSTRAINT audit_log_target_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_target_type_check
    CHECK (target_type IN ('tenant', 'user', 'app', 'identity_provider', 'signing_key', 'messaging_provider', 'login_settings')) NOT VALID;
ALTER TABLE audit_log VALIDATE CONSTRAINT audit_log_target_type_check;

-- +goose Down
ALTER TABLE audit_log DROP CONSTRAINT audit_log_target_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_target_type_check
    CHECK (target_type IN ('tenant', 'user', 'app', 'identity_provider', 'signing_key'));
