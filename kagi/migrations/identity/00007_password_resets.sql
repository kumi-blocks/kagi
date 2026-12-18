-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The console's reset links (ADR 30 phase B). Like the sign-in flows they belong to no tenant until the token is
-- used, so there is no RLS. Kagi keeps only the hash of the token; a person has at most one link, the last asked.
CREATE TABLE password_resets (
    token_hash bytea       PRIMARY KEY,
    tenant_id  uuid        NOT NULL,
    user_id    uuid        NOT NULL UNIQUE,
    client_ip  inet        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

CREATE INDEX password_resets_expiry_idx ON password_resets (expires_at);

-- The links asked for an email, known or not, count apart from the sign-in's failures.
ALTER TABLE sign_in_attempts DROP CONSTRAINT sign_in_attempts_key_kind_check;
ALTER TABLE sign_in_attempts ADD CONSTRAINT sign_in_attempts_key_kind_check
    CHECK (key_kind IN ('ip', 'email', 'discover', 'reset')) NOT VALID;
ALTER TABLE sign_in_attempts VALIDATE CONSTRAINT sign_in_attempts_key_kind_check;

-- +goose Down
DELETE FROM sign_in_attempts WHERE key_kind = 'reset';
ALTER TABLE sign_in_attempts DROP CONSTRAINT sign_in_attempts_key_kind_check;
ALTER TABLE sign_in_attempts ADD CONSTRAINT sign_in_attempts_key_kind_check
    CHECK (key_kind IN ('ip', 'email', 'discover'));
DROP TABLE password_resets;
