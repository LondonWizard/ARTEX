package memory

// migrations are applied in order, each exactly once, tracked in schema_migrations.
// The schema is the one named in D11. fp_ledger is the highest-value table: it makes
// refutation durable so a reviewer does not re-report, indefinitely, a claim that has
// already been disproved for a target.
var migrations = []struct {
	version int
	sql     string
}{
	{
		version: 1,
		sql: `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS episodic (
    event_id        TEXT PRIMARY KEY,
    engagement_id   TEXT NOT NULL,
    ts              TEXT NOT NULL,
    goal            TEXT,
    intent          TEXT,
    actions_json    TEXT,
    outcome         TEXT,
    evidence_refs   TEXT,
    privacy_level   TEXT,
    written_by_agent TEXT,
    source_tool     TEXT
);

CREATE TABLE IF NOT EXISTS semantic (
    memory_id     TEXT PRIMARY KEY,
    subject       TEXT NOT NULL,
    predicate     TEXT NOT NULL,
    value         TEXT,
    confidence    REAL,
    source        TEXT,
    trust_level   TEXT,
    act_class     TEXT,
    evidence_refs TEXT,
    valid_from    TEXT,
    valid_to      TEXT,
    superseded_by TEXT,
    access_count  INTEGER NOT NULL DEFAULT 0,
    last_access   TEXT
);

CREATE TABLE IF NOT EXISTS fp_ledger (
    fp_id                 TEXT PRIMARY KEY,
    target_key            TEXT NOT NULL,
    vendor_key            TEXT,
    stack_key             TEXT,
    claim_signature       TEXT NOT NULL,
    cwe_family            TEXT,
    sink_pattern_hash     TEXT,
    refutation_evidence_ref TEXT,
    refuted_by_agent      TEXT,
    refuted_at            TEXT,
    active_bool           INTEGER NOT NULL DEFAULT 1,
    recurrence_count      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_fp_claim ON fp_ledger (claim_signature);

CREATE TABLE IF NOT EXISTS inbox (
    entry_id             TEXT PRIMARY KEY,
    engagement_id        TEXT,
    ingress_path         TEXT NOT NULL,
    trust_level          TEXT NOT NULL,
    content              TEXT,
    provenance           TEXT,
    can_authorise_scope_bool INTEGER NOT NULL DEFAULT 0,
    valid_at             TEXT,
    invalid_at           TEXT,
    superseded_by        TEXT
);

CREATE TABLE IF NOT EXISTS lineage (
    derived_id TEXT NOT NULL,
    premise_id TEXT NOT NULL,
    PRIMARY KEY (derived_id, premise_id)
);
`,
	},
}
