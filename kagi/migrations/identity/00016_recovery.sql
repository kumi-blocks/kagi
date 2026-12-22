-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Who a customer tenant wants to get back in when it loses its admins, registered by one of them (ADR 42 section 5). No
-- answer to the platform has the address.
CREATE TABLE recovery_contacts (
    tenant_id  uuid        PRIMARY KEY,
    email      text        NOT NULL,
    set_by     text        NOT NULL,
    set_at     timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE recovery_contacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_contacts FORCE ROW LEVEL SECURITY;
CREATE POLICY recovery_contacts_tenant ON recovery_contacts
    USING (tenant_id = current_setting('kumi.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('kumi.tenant_id', true)::uuid);

-- The recoveries the platform started. The link works from usable_at to expires_at, and Kagi keeps only the hash of its
-- token. id is also the id of the person who accepts, when the tenant has nobody with the address.
CREATE TABLE recoveries (
    id            uuid        PRIMARY KEY,
    tenant_id     uuid        NOT NULL,
    token_hash    bytea       NOT NULL UNIQUE,
    requested_by  text        NOT NULL,
    requested_at  timestamptz NOT NULL,
    usable_at     timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL,
    cancelled_by  text        NOT NULL DEFAULT '',
    cancelled_at  timestamptz,
    accepted_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX recoveries_tenant_idx ON recoveries (tenant_id, id DESC);

ALTER TABLE recoveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE recoveries FORCE ROW LEVEL SECURITY;
CREATE POLICY recoveries_tenant ON recoveries
    USING (tenant_id = current_setting('kumi.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('kumi.tenant_id', true)::uuid);

-- Who opens a link says no tenant: find_recovery_by_token shows only the row of the token it is given.
CREATE POLICY recoveries_link ON recoveries FOR SELECT
    USING (encode(token_hash, 'hex') = current_setting('kumi.recovery_lookup', true));

-- +goose StatementBegin
CREATE FUNCTION find_recovery_by_token(hash bytea) RETURNS SETOF recoveries LANGUAGE plpgsql AS $$
BEGIN
    PERFORM set_config('kumi.recovery_lookup', encode(hash, 'hex'), true);
    RETURN QUERY SELECT * FROM recoveries WHERE token_hash = hash;
    PERFORM set_config('kumi.recovery_lookup', '', true);
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION find_recovery_by_token(bytea);
DROP TABLE recoveries;
DROP TABLE recovery_contacts;
