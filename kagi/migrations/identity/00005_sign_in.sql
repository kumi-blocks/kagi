-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The console sign-ins between the password and the code (ADR 30). The tenant is not known when a sign-in starts, so
-- there is no RLS, as in the outbox. Kagi keeps only the hash of the flow token; a flow lives 5 minutes, never longer.
CREATE TABLE sign_in_flows (
    id_hash        bytea       PRIMARY KEY,
    stage          text        NOT NULL CHECK (stage IN ('mfa', 'mfa_setup', 'password_change', 'sso')),
    tenant_id      uuid,
    user_id        uuid,
    first_factor   text        NOT NULL CHECK (first_factor IN ('pwd', 'fed')),
    code_challenge text        NOT NULL,
    nonce          text        NOT NULL,
    pending_secret bytea,
    client_ip      inet        NOT NULL,
    -- reason: failed codes of one flow, bounded by KAGI_SIGN_IN_FLOW_MFA_ATTEMPTS
    -- squawk-ignore prefer-bigint-over-int
    attempts       integer     NOT NULL DEFAULT 0,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL
);

CREATE INDEX sign_in_flows_expiry_idx ON sign_in_flows (expires_at);

-- The tries of the console sign-in, by the hash of the browser's IP or of the email, known or not, so every replica
-- counts the same and the lock of an unknown email reads as the lock of a known one.
CREATE TABLE sign_in_attempts (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    key_kind     text        NOT NULL CHECK (key_kind IN ('ip', 'email', 'discover')),
    key_hash     bytea       NOT NULL,
    failed       boolean     NOT NULL,
    attempted_at timestamptz NOT NULL
);

CREATE INDEX sign_in_attempts_key_idx ON sign_in_attempts (key_kind, key_hash, attempted_at);
CREATE INDEX sign_in_attempts_time_idx ON sign_in_attempts (attempted_at);

-- +goose Down
DROP TABLE sign_in_attempts;
DROP TABLE sign_in_flows;
