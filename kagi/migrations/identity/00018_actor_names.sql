-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- What Kagi last published on kagi.actor.v1 of each person and app (ADR 27). It makes the publication repeatable: a name
-- that is already here is not sent again, and the one of who was forgotten never is. The erasure of a tenant reads here
-- the keys it takes out of the topic (ADR 44), the forgotten ones included.
CREATE TABLE actor_names (
    tenant_id    uuid        NOT NULL,
    actor_id     text        NOT NULL,
    label        text        NOT NULL,
    published_at timestamptz NOT NULL,
    forgotten_at timestamptz,
    PRIMARY KEY (tenant_id, actor_id),
    CONSTRAINT actor_names_label_check CHECK ((forgotten_at IS NULL) = (label <> ''))
);

ALTER TABLE actor_names ENABLE ROW LEVEL SECURITY;
ALTER TABLE actor_names FORCE ROW LEVEL SECURITY;
CREATE POLICY actor_names_tenant ON actor_names
    USING (tenant_id = NULLIF(current_setting('kumi.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('kumi.tenant_id', true), '')::uuid);

-- +goose Down
DROP TABLE actor_names;
