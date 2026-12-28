-- Historical finding/risk snapshots for trends, SLA and executive reporting.
BEGIN;

CREATE TABLE IF NOT EXISTS finding_snapshot (
    id          bigserial   PRIMARY KEY,
    org_id      bigint      NOT NULL REFERENCES org (id) ON DELETE CASCADE,
    captured_at timestamptz NOT NULL DEFAULT now(),
    stats       jsonb       NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS finding_snapshot_org_idx ON finding_snapshot (org_id, captured_at DESC);

ALTER TABLE finding_snapshot ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_snapshot FORCE ROW LEVEL SECURITY;

CREATE POLICY finding_snapshot_rls ON finding_snapshot USING (org_id = current_org_id());

COMMIT;
