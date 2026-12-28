-- Per-finding triage state. Findings themselves remain entity facts on the
-- asset graph; this table attaches operator lifecycle metadata keyed by a
-- stable fingerprint (asset + finding value) so status survives rescans.
BEGIN;

CREATE TABLE IF NOT EXISTS finding_triage (
    id          bigserial   PRIMARY KEY,
    org_id      bigint      NOT NULL REFERENCES org (id) ON DELETE CASCADE,
    fingerprint text        NOT NULL,
    status      text        NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'confirmed', 'false-positive', 'accepted-risk', 'fixed', 'regressed')),
    assignee    text        NOT NULL DEFAULT '',
    notes       text        NOT NULL DEFAULT '',
    due_date    date,
    suppressed  boolean     NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, fingerprint)
);

CREATE INDEX IF NOT EXISTS finding_triage_org_status_idx ON finding_triage (org_id, status);

ALTER TABLE finding_triage ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_triage FORCE ROW LEVEL SECURITY;

CREATE POLICY finding_triage_rls ON finding_triage USING (org_id = current_org_id());

COMMIT;
