-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The code of a console sign-in is bound to the console's DPoP key (ADR 31, RFC 9449 section 10). A flow lives five
-- minutes, so the flows open at the upgrade end with it.
DELETE FROM sign_in_flows;
ALTER TABLE sign_in_flows ADD COLUMN dpop_jkt text NOT NULL CHECK (dpop_jkt ~ '^[A-Za-z0-9_-]{43}$');

-- +goose Down
ALTER TABLE sign_in_flows DROP COLUMN dpop_jkt;
