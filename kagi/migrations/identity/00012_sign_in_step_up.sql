-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- A flow the console opens to answer a product's challenge for a recent second factor asks it whatever the tenant's
-- policy (ADR 40).
ALTER TABLE sign_in_flows ADD COLUMN step_up boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE sign_in_flows DROP COLUMN step_up;
