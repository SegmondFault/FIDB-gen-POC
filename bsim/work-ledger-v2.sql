PRAGMA foreign_keys = ON;

CREATE TABLE campaign (
    campaign_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL
        CHECK (schema_version = 'fidb-bsim-c10-work-ledger/v2'),
    project_root TEXT NOT NULL,
    plan_path TEXT NOT NULL,
    plan_sha256 TEXT NOT NULL CHECK (length(plan_sha256) = 64),
    manifest_path TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL CHECK (length(manifest_sha256) = 64),
    selected_population_sha256 TEXT NOT NULL
        CHECK (length(selected_population_sha256) = 64),
    dispatch_path TEXT NOT NULL,
    dispatch_sha256 TEXT NOT NULL CHECK (length(dispatch_sha256) = 64),
    campaign_root TEXT NOT NULL,
    output_root TEXT NOT NULL,
    work_ledger_path TEXT NOT NULL,
    expected_libraries INTEGER NOT NULL CHECK (expected_libraries > 0),
    expected_jobs INTEGER NOT NULL CHECK (expected_jobs > 0),
    expected_canary_chunks INTEGER NOT NULL CHECK (expected_canary_chunks > 0),
    expected_production_chunks INTEGER NOT NULL
        CHECK (expected_production_chunks > 0),
    expected_chunks INTEGER NOT NULL
        CHECK (
            expected_chunks =
                expected_canary_chunks + expected_production_chunks
        ),
    state TEXT NOT NULL
        CHECK (state IN ('disarmed', 'armed', 'blocked', 'complete')),
    preflight_receipt_sha256 TEXT
        CHECK (
            preflight_receipt_sha256 IS NULL
            OR length(preflight_receipt_sha256) = 64
        ),
    block_reason TEXT,
    created_at TEXT NOT NULL,
    armed_at TEXT,
    disarmed_at TEXT,
    blocked_at TEXT,
    completed_at TEXT
);

CREATE TABLE qualification (
    library_id TEXT NOT NULL,
    workload_stratum_id TEXT NOT NULL,
    library_ordinal INTEGER NOT NULL CHECK (library_ordinal > 0),
    expected_jobs INTEGER NOT NULL CHECK (expected_jobs > 0),
    state TEXT NOT NULL CHECK (state IN ('pending', 'qualified')),
    receipt_sha256 TEXT
        CHECK (receipt_sha256 IS NULL OR length(receipt_sha256) = 64),
    qualified_at TEXT,
    PRIMARY KEY (library_id, workload_stratum_id),
    UNIQUE (library_ordinal)
);

CREATE TABLE chunk (
    chunk_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('canary', 'production')),
    sequence_ordinal INTEGER NOT NULL UNIQUE CHECK (sequence_ordinal > 0),
    library_id TEXT NOT NULL,
    workload_stratum_id TEXT NOT NULL,
    state TEXT NOT NULL
        CHECK (state IN ('planned', 'running', 'complete', 'failed')),
    cell_count INTEGER NOT NULL CHECK (cell_count > 0),
    receipt_sha256 TEXT
        CHECK (receipt_sha256 IS NULL OR length(receipt_sha256) = 64),
    started_at TEXT,
    completed_at TEXT,
    FOREIGN KEY (library_id, workload_stratum_id)
        REFERENCES qualification(library_id, workload_stratum_id)
);

CREATE TABLE job (
    source_cell_id TEXT PRIMARY KEY,
    chunk_id TEXT NOT NULL REFERENCES chunk(chunk_id),
    ordinal INTEGER NOT NULL CHECK (ordinal > 0),
    exact_identity TEXT NOT NULL UNIQUE,
    library_id TEXT NOT NULL,
    workload_stratum_id TEXT NOT NULL,
    state TEXT NOT NULL
        CHECK (state IN ('planned', 'running', 'complete', 'failed')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    output_path TEXT,
    result_sha256 TEXT
        CHECK (result_sha256 IS NULL OR length(result_sha256) = 64),
    semantic_sha256 TEXT
        CHECK (semantic_sha256 IS NULL OR length(semantic_sha256) = 64),
    bundle_sha256 TEXT
        CHECK (bundle_sha256 IS NULL OR length(bundle_sha256) = 64),
    vector_index_path TEXT,
    vector_index_sha256 TEXT
        CHECK (vector_index_sha256 IS NULL OR length(vector_index_sha256) = 64),
    vector_index_count INTEGER
        CHECK (vector_index_count IS NULL OR vector_index_count >= 0),
    vector_index_admitted_at TEXT,
    error TEXT,
    started_at TEXT,
    completed_at TEXT,
    UNIQUE (chunk_id, ordinal),
    FOREIGN KEY (library_id, workload_stratum_id)
        REFERENCES qualification(library_id, workload_stratum_id)
);

CREATE TABLE vector_mapping (
    vector_hash64 TEXT PRIMARY KEY CHECK (length(vector_hash64) = 16),
    vector_sha256 TEXT NOT NULL CHECK (length(vector_sha256) = 64)
);

CREATE TABLE vector_occurrence (
    source_cell_id TEXT NOT NULL REFERENCES job(source_cell_id),
    vector_hash64 TEXT NOT NULL REFERENCES vector_mapping(vector_hash64),
    vector_sha256 TEXT NOT NULL CHECK (length(vector_sha256) = 64),
    PRIMARY KEY (source_cell_id, vector_hash64)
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
        SELECT 1
        FROM chunk
        WHERE state = 'running' AND chunk_id <> NEW.chunk_id
    ) THEN RAISE(ABORT, 'another chunk is already running') END;
END;

CREATE TRIGGER immutable_campaign_identity
BEFORE UPDATE OF
    project_root,
    plan_path,
    plan_sha256,
    manifest_path,
    manifest_sha256,
    selected_population_sha256,
    dispatch_path,
    dispatch_sha256,
    campaign_root,
    output_root,
    work_ledger_path,
    expected_libraries,
    expected_jobs,
    expected_canary_chunks,
    expected_production_chunks,
    expected_chunks
ON campaign
BEGIN
    SELECT RAISE(ABORT, 'campaign identity is immutable');
END;

CREATE TRIGGER terminal_campaign_is_immutable
BEFORE UPDATE ON campaign
WHEN OLD.state IN ('blocked', 'complete')
BEGIN
    SELECT RAISE(ABORT, 'terminal campaign is immutable');
END;

CREATE TRIGGER immutable_qualification_identity
BEFORE UPDATE OF
    library_id,
    workload_stratum_id,
    library_ordinal,
    expected_jobs
ON qualification
BEGIN
    SELECT RAISE(ABORT, 'qualification identity is immutable');
END;

CREATE TRIGGER qualified_record_is_immutable
BEFORE UPDATE ON qualification
WHEN OLD.state = 'qualified'
BEGIN
    SELECT RAISE(ABORT, 'qualified record is immutable');
END;

CREATE TRIGGER immutable_chunk_identity
BEFORE UPDATE OF
    kind,
    sequence_ordinal,
    library_id,
    workload_stratum_id,
    cell_count
ON chunk
BEGIN
    SELECT RAISE(ABORT, 'chunk identity is immutable');
END;

CREATE TRIGGER terminal_chunk_is_immutable
BEFORE UPDATE ON chunk
WHEN OLD.state IN ('complete', 'failed')
BEGIN
    SELECT RAISE(ABORT, 'terminal chunk is immutable');
END;

CREATE TRIGGER immutable_job_identity
BEFORE UPDATE OF
    source_cell_id,
    chunk_id,
    ordinal,
    exact_identity,
    library_id,
    workload_stratum_id
ON job
BEGIN
    SELECT RAISE(ABORT, 'job identity is immutable');
END;

CREATE TRIGGER terminal_job_is_immutable
BEFORE UPDATE ON job
WHEN OLD.state IN ('complete', 'failed')
BEGIN
    SELECT RAISE(ABORT, 'terminal job is immutable');
END;

CREATE TRIGGER vector_mappings_are_immutable_update
BEFORE UPDATE ON vector_mapping
BEGIN
    SELECT RAISE(ABORT, 'vector mappings are immutable');
END;

CREATE TRIGGER vector_mappings_are_immutable_delete
BEFORE DELETE ON vector_mapping
BEGIN
    SELECT RAISE(ABORT, 'vector mappings are immutable');
END;

CREATE TRIGGER vector_occurrences_are_immutable_update
BEFORE UPDATE ON vector_occurrence
BEGIN
    SELECT RAISE(ABORT, 'vector occurrences are immutable');
END;

CREATE TRIGGER vector_occurrences_are_immutable_delete
BEFORE DELETE ON vector_occurrence
BEGIN
    SELECT RAISE(ABORT, 'vector occurrences are immutable');
END;

CREATE TRIGGER campaign_rows_cannot_be_deleted
BEFORE DELETE ON campaign
BEGIN
    SELECT RAISE(ABORT, 'campaign rows cannot be deleted');
END;

CREATE TRIGGER qualification_rows_cannot_be_deleted
BEFORE DELETE ON qualification
BEGIN
    SELECT RAISE(ABORT, 'qualification rows cannot be deleted');
END;

CREATE TRIGGER chunk_rows_cannot_be_deleted
BEFORE DELETE ON chunk
BEGIN
    SELECT RAISE(ABORT, 'chunk rows cannot be deleted');
END;

CREATE TRIGGER job_rows_cannot_be_deleted
BEFORE DELETE ON job
BEGIN
    SELECT RAISE(ABORT, 'job rows cannot be deleted');
END;

CREATE TRIGGER events_are_append_only_update
BEFORE UPDATE ON event
BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;

CREATE TRIGGER events_are_append_only_delete
BEFORE DELETE ON event
BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;
