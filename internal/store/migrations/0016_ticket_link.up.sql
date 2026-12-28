-- Links between findings and external issue trackers for status write-back.
BEGIN;

CREATE TABLE IF NOT EXISTS ticket_link (
    id          bigserial   PRIMARY KEY,
    org_id      bigint      NOT NULL REFERENCES org (id) ON DELETE CASCADE,
    fingerprint text        NOT NULL,
    provider    text        NOT NULL,
    target      text        NOT NULL,
    ticket_id   text        NOT NULL,
    ticket_url  text        NOT NULL DEFAULT '',
    status      text        NOT NULL DEFAULT 'open',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, fingerprint, provider, target)
);

CREATE INDEX IF NOT EXISTS ticket_link_org_provider_idx ON ticket_link (org_id, provider, target);

ALTER TABLE ticket_link ENABLE ROW LEVEL SECURITY;
ALTER TABLE ticket_link FORCE ROW LEVEL SECURITY;

CREATE POLICY ticket_link_rls ON ticket_link USING (org_id = current_org_id());

COMMIT;
