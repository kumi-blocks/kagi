-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The platform's invitations of the first admin of each customer tenant (ADR 42 section 5). id is also the id the person
-- gets when they accept. Kagi keeps only the hash of the link's token, and a new link replaces the hash of the former.
CREATE TABLE invitations (
    id           uuid        PRIMARY KEY,
    tenant_id    uuid        NOT NULL,
    username     text        NOT NULL,
    display_name text        NOT NULL DEFAULT '',
    email        text        NOT NULL,
    token_hash   bytea       NOT NULL UNIQUE,
    sent_by      text        NOT NULL,
    sent_at      timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    accepted_at  timestamptz,
    cancelled_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX invitations_tenant_idx ON invitations (tenant_id, id DESC);
CREATE UNIQUE INDEX invitations_current_key ON invitations (tenant_id) WHERE cancelled_at IS NULL;

ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY invitations_tenant ON invitations
    USING (tenant_id = current_setting('kumi.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('kumi.tenant_id', true)::uuid);

-- Who opens a link says no tenant: find_invitation_by_token shows only the row of the token it is given.
CREATE POLICY invitations_link ON invitations FOR SELECT
    USING (encode(token_hash, 'hex') = current_setting('kumi.invitation_lookup', true));

-- +goose StatementBegin
CREATE FUNCTION find_invitation_by_token(hash bytea) RETURNS SETOF invitations LANGUAGE plpgsql AS $$
BEGIN
    PERFORM set_config('kumi.invitation_lookup', encode(hash, 'hex'), true);
    RETURN QUERY SELECT * FROM invitations WHERE token_hash = hash;
    PERFORM set_config('kumi.invitation_lookup', '', true);
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION find_invitation_by_token(bytea);
DROP TABLE invitations;
