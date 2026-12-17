-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Registry of the Hashira tenants Kagi serves. Platform data, read for every tenant: no RLS.
-- status_version is the Hashira tenant version of the status, so an older event never undoes a newer one.
CREATE TABLE tenants (
    id             uuid        PRIMARY KEY,
    status         text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    status_version bigint      NOT NULL DEFAULT 0,
    provisioned_at timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- Who did what to whom, from where and with what result. Insert only and never a secret (ADR-0031 §6).
CREATE TABLE audit_log (
    id              uuid        PRIMARY KEY,
    tenant_id       uuid        NOT NULL,
    actor_subject   text        NOT NULL,
    actor_client_id text,
    action          text        NOT NULL,
    target_type     text        NOT NULL CHECK (target_type IN ('tenant', 'user', 'app', 'identity_provider', 'signing_key')),
    target_id       text        NOT NULL,
    origin_channel  text        NOT NULL CHECK (origin_channel IN ('api', 'event', 'worker')),
    origin_ip       text,
    result          text        NOT NULL CHECK (result IN ('success', 'failure')),
    error_code      text,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_log_tenant_idx ON audit_log (tenant_id, id DESC);

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_log_tenant ON audit_log
    USING (tenant_id = current_setting('kumi.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('kumi.tenant_id', true)::uuid);

-- +goose StatementBegin
CREATE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append only';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

-- The versions of the signing key ring Kagi published in the JWKS and when each started to sign. The key port's
-- own creation time is not reliable (the local provider reads it from the file), so the rotation keeps its own.
CREATE TABLE signing_keys (
    ring         text        NOT NULL,
    kid          text        NOT NULL,
    published_at timestamptz NOT NULL,
    activated_at timestamptz,
    PRIMARY KEY (ring, kid)
);

-- One relay publishes the events of every tenant, so the outbox has no RLS; tenant_id goes to the ce tenantid header.
CREATE TABLE outbox (
    id                uuid        PRIMARY KEY,
    tenant_id         uuid        NOT NULL,
    aggregate_type    text        NOT NULL,
    aggregate_id      text        NOT NULL,
    aggregate_version bigint      NOT NULL,
    event_type        text        NOT NULL,
    topic             text        NOT NULL,
    headers           jsonb       NOT NULL DEFAULT '{}',
    payload           bytea       NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    published_at      timestamptz,
    -- reason: relay retry counter, bounded by the retry policy
    -- squawk-ignore prefer-bigint-over-int
    attempts          integer     NOT NULL DEFAULT 0,
    last_error        text
);

CREATE INDEX outbox_pending_idx ON outbox (created_at) WHERE published_at IS NULL;
