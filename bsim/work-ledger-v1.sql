PRAGMA foreign_keys = ON;

CREATE TABLE campaign (
    campaign_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL CHECK (schema_version = 'fidb-bsim-work-ledger/v1'),
    plan_sha256 TEXT NOT NULL CHECK (length(plan_sha256) = 64),
    manifest_sha256 TEXT NOT NULL CHECK (length(manifest_sha256) = 64),
    source_population_sha256 TEXT NOT NULL CHECK (length(source_population_sha256) = 64),
    state TEXT NOT NULL CHECK (state IN ('disarmed', 'armed')),
    created_at TEXT NOT NULL
);

CREATE TABLE chunk (
    chunk_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('canary', 'production')),
    ordinal INTEGER NOT NULL CHECK (ordinal > 0),
    state TEXT NOT NULL CHECK (state IN ('planned', 'running', 'complete', 'failed')),
    cell_count INTEGER NOT NULL CHECK (cell_count > 0),
    project_apparent_bytes INTEGER NOT NULL CHECK (project_apparent_bytes >= 0),
    fid_attempted_functions INTEGER NOT NULL CHECK (fid_attempted_functions >= 0),
    oversized_single_cell INTEGER NOT NULL CHECK (oversized_single_cell IN (0, 1)),
    started_at TEXT,
    completed_at TEXT,
    receipt_sha256 TEXT CHECK (receipt_sha256 IS NULL OR length(receipt_sha256) = 64),
    UNIQUE (kind, ordinal)
);

CREATE TABLE job (
    source_cell_id TEXT PRIMARY KEY,
    chunk_id TEXT NOT NULL REFERENCES chunk(chunk_id),
    ordinal INTEGER NOT NULL CHECK (ordinal > 0),
    exact_identity TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('planned', 'running', 'complete', 'failed')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    output_path TEXT,
    result_sha256 TEXT CHECK (result_sha256 IS NULL OR length(result_sha256) = 64),
    semantic_sha256 TEXT CHECK (semantic_sha256 IS NULL OR length(semantic_sha256) = 64),
    bundle_sha256 TEXT CHECK (bundle_sha256 IS NULL OR length(bundle_sha256) = 64),
    error TEXT,
    started_at TEXT,
    completed_at TEXT,
    UNIQUE (chunk_id, ordinal)
);

CREATE TABLE event (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    chunk_id TEXT REFERENCES chunk(chunk_id),
    source_cell_id TEXT REFERENCES job(source_cell_id),
    detail_json TEXT NOT NULL
);

CREATE TRIGGER one_running_chunk
BEFORE UPDATE OF state ON chunk
WHEN NEW.state = 'running' AND OLD.state <> 'running'
BEGIN
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM chunk WHERE state = 'running' AND chunk_id <> NEW.chunk_id
    ) THEN RAISE(ABORT, 'another chunk is already running') END;
END;

CREATE TRIGGER immutable_chunk_identity
BEFORE UPDATE OF kind, ordinal, cell_count, project_apparent_bytes,
                 fid_attempted_functions, oversized_single_cell ON chunk
BEGIN
    SELECT RAISE(ABORT, 'chunk identity is immutable');
END;

CREATE TRIGGER immutable_job_identity
BEFORE UPDATE OF chunk_id, ordinal, exact_identity ON job
BEGIN
    SELECT RAISE(ABORT, 'job identity is immutable');
END;
