-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- An invitation is asked by one operator and sent once another confirms it (ADR 42 section 5). Until then it has no
-- link, and expires_at is when the request ends. The ones from before were sent by the operator who asked.
ALTER TABLE invitations ADD COLUMN requested_by text, ADD COLUMN requested_at timestamptz;
ALTER TABLE invitations ALTER COLUMN token_hash DROP NOT NULL, ALTER COLUMN sent_by DROP NOT NULL, ALTER COLUMN sent_at DROP NOT NULL;
ALTER TABLE invitations NO FORCE ROW LEVEL SECURITY;
UPDATE invitations SET requested_by = sent_by, requested_at = sent_at;
ALTER TABLE invitations FORCE ROW LEVEL SECURITY;
ALTER TABLE invitations ALTER COLUMN requested_by SET NOT NULL, ALTER COLUMN requested_at SET NOT NULL;

-- What a second operator confirmed of the operator access of each person of the platform tenant, and the request that
-- waits for one. The profiles and the scopes a person was given are kept in the identity provider.
CREATE TABLE operator_access (
    user_id            uuid        PRIMARY KEY,
    tenant_id          uuid        NOT NULL,
    profiles           text[]      NOT NULL DEFAULT '{}',
    scopes             text[]      NOT NULL DEFAULT '{}',
    granted_by         text[]      NOT NULL DEFAULT '{}',
    confirmed_by       text        NOT NULL DEFAULT '',
    confirmed_at       timestamptz,
    confirmed_alone    boolean     NOT NULL DEFAULT false,
    request_id         uuid        UNIQUE,
    request_profiles   text[]      NOT NULL DEFAULT '{}',
    request_scopes     text[]      NOT NULL DEFAULT '{}',
    requested_by       text[]      NOT NULL DEFAULT '{}',
    requested_at       timestamptz,
    request_expires_at timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE operator_access ENABLE ROW LEVEL SECURITY;
ALTER TABLE operator_access FORCE ROW LEVEL SECURITY;
CREATE POLICY operator_access_tenant ON operator_access
    USING (tenant_id = current_setting('kumi.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('kumi.tenant_id', true)::uuid);

-- +goose Down
DROP TABLE operator_access;
DELETE FROM invitations WHERE sent_at IS NULL;
ALTER TABLE invitations ALTER COLUMN token_hash SET NOT NULL, ALTER COLUMN sent_by SET NOT NULL, ALTER COLUMN sent_at SET NOT NULL;
ALTER TABLE invitations DROP COLUMN requested_at, DROP COLUMN requested_by;
