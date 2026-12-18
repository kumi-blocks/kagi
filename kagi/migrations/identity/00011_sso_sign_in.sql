-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The people linked to the immutable subject of their tenant's identity provider (ADR 34 point 2): sub, or the oid of
-- a Microsoft directory. A subject is one person of the installation, and a person has one link per provider.
CREATE TABLE federated_identities (
    tenant_id     uuid        NOT NULL,
    user_id       uuid        NOT NULL,
    provider_name text        NOT NULL,
    issuer        text        NOT NULL,
    subject       text        NOT NULL,
    email_at_link text        NOT NULL,
    last_email    text        NOT NULL,
    linked_at     timestamptz NOT NULL,
    last_seen_at  timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, provider_name, user_id),
    CONSTRAINT federated_identities_subject_key UNIQUE (issuer, subject)
);

CREATE INDEX federated_identities_user_idx ON federated_identities (tenant_id, user_id);

ALTER TABLE federated_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE federated_identities FORCE ROW LEVEL SECURITY;
CREATE POLICY federated_identities_tenant ON federated_identities
    USING (tenant_id = current_setting('kumi.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('kumi.tenant_id', true)::uuid);

-- A flow at sso keeps the request to the tenant's provider; the state is taken once.
ALTER TABLE sign_in_flows ADD COLUMN provider_name text;
ALTER TABLE sign_in_flows ADD COLUMN sso_domain text;
ALTER TABLE sign_in_flows ADD COLUMN idp_state_hash bytea;
ALTER TABLE sign_in_flows ADD COLUMN idp_nonce text;
ALTER TABLE sign_in_flows ADD COLUMN idp_verifier bytea;

-- The sign-in finds the tenant of an email's verified domain before it knows any tenant (ADR 34 point 1). The
-- function opens, for its own query only, the verified rows of every tenant.
CREATE POLICY tenant_domains_sign_in ON tenant_domains FOR SELECT
    USING (status = 'verified' AND current_setting('kumi.domain_lookup', true) = 'on');

-- +goose StatementBegin
CREATE FUNCTION find_verified_domain_tenant(name text) RETURNS uuid LANGUAGE plpgsql AS $$
DECLARE
    found uuid;
BEGIN
    PERFORM set_config('kumi.domain_lookup', 'on', true);
    SELECT tenant_id INTO found FROM tenant_domains WHERE domain = name AND status = 'verified';
    PERFORM set_config('kumi.domain_lookup', '', true);
    RETURN found;
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION find_verified_domain_tenant(text);
DROP POLICY tenant_domains_sign_in ON tenant_domains;
ALTER TABLE sign_in_flows DROP COLUMN idp_verifier;
ALTER TABLE sign_in_flows DROP COLUMN idp_nonce;
ALTER TABLE sign_in_flows DROP COLUMN idp_state_hash;
ALTER TABLE sign_in_flows DROP COLUMN sso_domain;
ALTER TABLE sign_in_flows DROP COLUMN provider_name;
DROP TABLE federated_identities;
