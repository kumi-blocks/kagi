-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The temporary passwords Kagi issued and who asked for them: the tenant itself or the platform (ADR 29). Whether the
-- person already changed it lives in the identity provider, which checks it at the sign-in.
CREATE TABLE initial_credentials (
    tenant_id         uuid        NOT NULL,
    user_id           uuid        NOT NULL,
    issued_by_tenant  uuid        NOT NULL,
    issued_by_subject text        NOT NULL,
    issued_at         timestamptz NOT NULL,
    expires_at        timestamptz NOT NULL,
    cancelled_at      timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id)
);

CREATE INDEX initial_credentials_issuer_idx ON initial_credentials (tenant_id, issued_by_tenant, user_id DESC);

ALTER TABLE initial_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE initial_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY initial_credentials_tenant ON initial_credentials
    USING (tenant_id = current_setting('kumi.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('kumi.tenant_id', true)::uuid);

-- +goose Down
DROP TABLE initial_credentials;
