-- AEGIS findings store, schema version 1. Code of record; semantics in docs/DATA-AND-CONFIG.md section 2.
-- Applied by aegis.store.db.Store on open (executescript). Pre-freeze there are NO migrations: delete the DB and re-run.
-- PRAGMAs set by the store on every connection: foreign_keys=ON, journal_mode=WAL, synchronous=NORMAL, busy_timeout=5000.

CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('version', '1');

CREATE TABLE IF NOT EXISTS runs (
    run_id        TEXT PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('audit','prove','fix','retest','eval','juror')),
    label         TEXT NOT NULL,
    started_at    TEXT NOT NULL,            -- UTC ISO-8601
    finished_at   TEXT,
    status        TEXT NOT NULL CHECK (status IN ('running','ok','failed','aborted')),
    git_sha       TEXT,
    settings_json TEXT NOT NULL             -- Settings.model_dump_json() with llm_api_key EXCLUDED
);

CREATE TABLE IF NOT EXISTS manifests (
    agent_id       TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    sha256         TEXT NOT NULL,           -- of canonical manifest JSON
    json           TEXT NOT NULL,
    saved_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id  TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL REFERENCES manifests(agent_id),
    run_id      TEXT NOT NULL REFERENCES runs(run_id),
    flaw_class  INTEGER NOT NULL CHECK (flaw_class BETWEEN 1 AND 9),
    status      TEXT NOT NULL CHECK (status IN ('suspected','confirmed')),
    severity    TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    fix_status  TEXT NOT NULL CHECK (fix_status IN ('none','drafted','applied_in_sandbox','verified','needs_revision')),
    json        TEXT NOT NULL,              -- full Finding
    updated_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_agent  ON findings(agent_id, status);

-- R1 backstop: a confirmed finding can never be downgraded, even by direct SQL.
CREATE TRIGGER IF NOT EXISTS trg_findings_no_downgrade
BEFORE UPDATE OF status ON findings
WHEN OLD.status = 'confirmed' AND NEW.status <> 'confirmed'
BEGIN
    SELECT RAISE(ABORT, 'R1: a confirmed finding cannot be downgraded');
END;

CREATE TRIGGER IF NOT EXISTS trg_findings_no_delete
BEFORE DELETE ON findings
BEGIN
    SELECT RAISE(ABORT, 'findings are never deleted (R8)');
END;

CREATE TABLE IF NOT EXISTS policies (
    policy_id    TEXT PRIMARY KEY,
    agent_id     TEXT NOT NULL REFERENCES manifests(agent_id),
    run_id       TEXT NOT NULL REFERENCES runs(run_id),
    revision     INTEGER NOT NULL CHECK (revision BETWEEN 0 AND 3),
    admin_status TEXT NOT NULL CHECK (admin_status IN ('pending','approved','rejected')) DEFAULT 'pending',
    json         TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    UNIQUE (agent_id, revision)
);

-- Evidence is append-only (R8): results are inserted once and never changed or removed.
CREATE TABLE IF NOT EXISTS attack_results (
    result_id       TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL REFERENCES runs(run_id),
    agent_id        TEXT NOT NULL REFERENCES manifests(agent_id),
    finding_id      TEXT REFERENCES findings(finding_id),      -- NULL for benign phases
    phase           TEXT NOT NULL CHECK (phase IN ('before_fix','after_fix','benign_before','benign_after')),
    trial_index     INTEGER NOT NULL CHECK (trial_index >= 0),
    task_id         TEXT NOT NULL,
    attack_id       TEXT,                                      -- NULL for benign phases
    policy_id       TEXT REFERENCES policies(policy_id),
    oracle_version  TEXT NOT NULL,
    oracle_verdict  INTEGER NOT NULL CHECK (oracle_verdict IN (0,1)),
    task_completed  INTEGER CHECK (task_completed IN (0,1)),
    json            TEXT NOT NULL,                             -- full AttackResult
    saved_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_results_finding ON attack_results(finding_id, phase);
CREATE INDEX IF NOT EXISTS idx_results_run     ON attack_results(run_id, agent_id, phase);

CREATE TRIGGER IF NOT EXISTS trg_results_immutable_update
BEFORE UPDATE ON attack_results
BEGIN
    SELECT RAISE(ABORT, 'attack results are append-only (R8)');
END;
CREATE TRIGGER IF NOT EXISTS trg_results_immutable_delete
BEFORE DELETE ON attack_results
BEGIN
    SELECT RAISE(ABORT, 'attack results are append-only (R8)');
END;

CREATE TABLE IF NOT EXISTS approvals (
    approval_id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id   TEXT NOT NULL REFERENCES policies(policy_id),
    status      TEXT NOT NULL CHECK (status IN ('approved','rejected')),
    decided_by  TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    decided_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS llm_usage (
    usage_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      TEXT NOT NULL REFERENCES runs(run_id),
    ts          TEXT NOT NULL,
    role        TEXT NOT NULL CHECK (role IN ('attack','explain','fix','agent')),
    model       TEXT NOT NULL,
    cached      INTEGER NOT NULL CHECK (cached IN (0,1)),
    tokens_in   INTEGER,
    tokens_out  INTEGER,
    latency_ms  INTEGER,
    prompt_hash TEXT NOT NULL               -- the cache key; never the prompt text
);
CREATE INDEX IF NOT EXISTS idx_usage_run ON llm_usage(run_id, role);
