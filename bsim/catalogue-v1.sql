-- Immutable metadata catalogue for portable BSim evidence.
--
-- Vector payloads do not belong in this SQLite database.  They live in
-- content-addressed, compressed signature bundles and in a rebuildable,
-- Ghidra-owned BSim query database.  This catalogue binds those objects to
-- sealed FID production cells.  Later import generations receive separate,
-- evidence-catalogue-bound sidecars from database-generation-v1.sql.

PRAGMA foreign_keys = ON;
PRAGMA application_id = 1112754509; -- ASCII "BSIM"
PRAGMA user_version = 1;

CREATE TABLE catalogue (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version TEXT NOT NULL CHECK (schema_version = 'fidb-bsim-catalogue/v1'),
    generation_id TEXT NOT NULL,
    authority_id TEXT NOT NULL,
    authority_sha256 TEXT NOT NULL
        CHECK (length(authority_sha256) = 64 AND authority_sha256 NOT GLOB '*[^0-9a-f]*'),
    source_population_digest TEXT NOT NULL
        CHECK (length(source_population_digest) = 64 AND source_population_digest NOT GLOB '*[^0-9a-f]*'),
    expected_source_cells INTEGER NOT NULL CHECK (expected_source_cells > 0),
    created_at TEXT NOT NULL
) STRICT;

CREATE TABLE artifact_object (
    sha256 TEXT PRIMARY KEY
        CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    media_type TEXT NOT NULL,
    encoding TEXT NOT NULL,
    object_key TEXT NOT NULL UNIQUE,
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes >= 0),
    uncompressed_sha256 TEXT
        CHECK (
            uncompressed_sha256 IS NULL OR
            (length(uncompressed_sha256) = 64 AND uncompressed_sha256 NOT GLOB '*[^0-9a-f]*')
        ),
    uncompressed_bytes INTEGER CHECK (uncompressed_bytes IS NULL OR uncompressed_bytes >= 0),
    CHECK (
        (uncompressed_sha256 IS NULL AND uncompressed_bytes IS NULL) OR
        (uncompressed_sha256 IS NOT NULL AND uncompressed_bytes IS NOT NULL)
    )
) STRICT;

CREATE TABLE bsim_profile (
    profile_id TEXT PRIMARY KEY,
    ghidra_version TEXT NOT NULL,
    ghidra_build TEXT NOT NULL,
    ghidra_runtime_manifest_schema TEXT NOT NULL,
    ghidra_runtime_manifest_sha256 TEXT NOT NULL
        REFERENCES artifact_object(sha256) DEFERRABLE INITIALLY DEFERRED
        CHECK (
            length(ghidra_runtime_manifest_sha256) = 64 AND
            ghidra_runtime_manifest_sha256 NOT GLOB '*[^0-9a-f]*'
        ),
    ghidra_application_sha256 TEXT NOT NULL
        CHECK (length(ghidra_application_sha256) = 64 AND ghidra_application_sha256 NOT GLOB '*[^0-9a-f]*'),
    bsim_jar_sha256 TEXT NOT NULL
        CHECK (length(bsim_jar_sha256) = 64 AND bsim_jar_sha256 NOT GLOB '*[^0-9a-f]*'),
    native_decompiler_sha256 TEXT NOT NULL
        CHECK (length(native_decompiler_sha256) = 64 AND native_decompiler_sha256 NOT GLOB '*[^0-9a-f]*'),
    configuration_name TEXT NOT NULL,
    configuration_sha256 TEXT NOT NULL
        CHECK (length(configuration_sha256) = 64 AND configuration_sha256 NOT GLOB '*[^0-9a-f]*'),
    weights_sha256 TEXT NOT NULL
        CHECK (length(weights_sha256) = 64 AND weights_sha256 NOT GLOB '*[^0-9a-f]*'),
    settings TEXT NOT NULL,
    decompiler_signature_major INTEGER NOT NULL CHECK (decompiler_signature_major >= 0),
    decompiler_signature_minor INTEGER NOT NULL CHECK (decompiler_signature_minor >= 0),
    xml_layout_version INTEGER NOT NULL CHECK (xml_layout_version >= 0),
    track_call_graph INTEGER NOT NULL CHECK (track_call_graph IN (0, 1)),
    effective_function_timeout_seconds INTEGER NOT NULL
        CHECK (effective_function_timeout_seconds > 0),
    function_timeout_source TEXT NOT NULL,
    exporter_id TEXT NOT NULL,
    exporter_sha256 TEXT NOT NULL
        CHECK (length(exporter_sha256) = 64 AND exporter_sha256 NOT GLOB '*[^0-9a-f]*'),
    semantic_normalizer_id TEXT NOT NULL,
    semantic_normalizer_sha256 TEXT NOT NULL
        CHECK (
            length(semantic_normalizer_sha256) = 64 AND
            semantic_normalizer_sha256 NOT GLOB '*[^0-9a-f]*'
        ),
    inventory_reconciler_id TEXT NOT NULL,
    inventory_reconciler_sha256 TEXT NOT NULL
        CHECK (
            length(inventory_reconciler_sha256) = 64 AND
            inventory_reconciler_sha256 NOT GLOB '*[^0-9a-f]*'
        )
) STRICT;

CREATE TABLE source_cell (
    source_cell_id TEXT PRIMARY KEY,
    exact_identity TEXT NOT NULL UNIQUE,
    job_id TEXT NOT NULL,
    attempt_ordinal INTEGER NOT NULL CHECK (attempt_ordinal > 0),
    cell_seal_sha256 TEXT NOT NULL UNIQUE
        CHECK (length(cell_seal_sha256) = 64 AND cell_seal_sha256 NOT GLOB '*[^0-9a-f]*'),
    resolved_cell_sha256 TEXT NOT NULL
        CHECK (length(resolved_cell_sha256) = 64 AND resolved_cell_sha256 NOT GLOB '*[^0-9a-f]*'),
    pipeline_manifest_sha256 TEXT NOT NULL
        CHECK (length(pipeline_manifest_sha256) = 64 AND pipeline_manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
    library_id TEXT NOT NULL,
    library_version TEXT NOT NULL,
    route_id TEXT NOT NULL,
    treatment_id TEXT NOT NULL,
    reference_form TEXT NOT NULL,
    language_id TEXT NOT NULL,
    compiler_spec_id TEXT NOT NULL,
    analysis_policy_id TEXT NOT NULL,
    analysis_policy_sha256 TEXT NOT NULL
        CHECK (length(analysis_policy_sha256) = 64 AND analysis_policy_sha256 NOT GLOB '*[^0-9a-f]*'),
    project_tree_sha256 TEXT NOT NULL
        CHECK (length(project_tree_sha256) = 64 AND project_tree_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK (
        exact_identity =
        library_id || '@' || library_version || ':' || route_id || ':' || treatment_id
    )
) STRICT;

CREATE TABLE bsim_asset (
    asset_id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES bsim_profile(profile_id),
    payload_sha256 TEXT NOT NULL REFERENCES artifact_object(sha256),
    manifest_sha256 TEXT NOT NULL REFERENCES artifact_object(sha256),
    semantic_sha256 TEXT NOT NULL
        CHECK (length(semantic_sha256) = 64 AND semantic_sha256 NOT GLOB '*[^0-9a-f]*'),
    programs_expected INTEGER NOT NULL CHECK (programs_expected > 0),
    programs_vectorized INTEGER NOT NULL CHECK (programs_vectorized >= 0),
    programs_zero_signature INTEGER NOT NULL CHECK (programs_zero_signature >= 0),
    functions_total INTEGER NOT NULL CHECK (functions_total >= 0),
    functions_eligible INTEGER NOT NULL CHECK (functions_eligible >= 0),
    signatures_emitted INTEGER NOT NULL CHECK (signatures_emitted >= 0),
    callgraph_edges INTEGER NOT NULL CHECK (callgraph_edges >= 0),
    functions_flagged INTEGER NOT NULL CHECK (functions_flagged >= 0),
    function_errors INTEGER NOT NULL CHECK (function_errors >= 0),
    created_at TEXT NOT NULL,
    CHECK (programs_expected = programs_vectorized + programs_zero_signature),
    CHECK (functions_total >= functions_eligible),
    CHECK (functions_eligible >= signatures_emitted),
    CHECK (functions_eligible = signatures_emitted + function_errors),
    CHECK (signatures_emitted >= functions_flagged),
    UNIQUE (asset_id, profile_id)
) STRICT;

CREATE INDEX bsim_asset_profile ON bsim_asset(profile_id);
CREATE INDEX bsim_asset_semantic ON bsim_asset(profile_id, semantic_sha256);

CREATE TABLE bsim_asset_provenance (
    asset_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    source_cell_id TEXT NOT NULL REFERENCES source_cell(source_cell_id),
    receipt_sha256 TEXT NOT NULL REFERENCES artifact_object(sha256),
    PRIMARY KEY (asset_id, source_cell_id),
    UNIQUE (source_cell_id, profile_id),
    FOREIGN KEY (asset_id, profile_id) REFERENCES bsim_asset(asset_id, profile_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE bsim_program (
    asset_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    program_key TEXT NOT NULL,
    domain_path TEXT NOT NULL,
    input_sha256 TEXT NOT NULL REFERENCES artifact_object(sha256)
        CHECK (length(input_sha256) = 64 AND input_sha256 NOT GLOB '*[^0-9a-f]*'),
    executable_md5 TEXT NOT NULL
        CHECK (length(executable_md5) = 32 AND executable_md5 NOT GLOB '*[^0-9a-f]*'),
    language_id TEXT NOT NULL,
    compiler_spec_id TEXT NOT NULL,
    xml_member_sha256 TEXT
        CHECK (
            xml_member_sha256 IS NULL OR
            (length(xml_member_sha256) = 64 AND xml_member_sha256 NOT GLOB '*[^0-9a-f]*')
        ),
    semantic_sha256 TEXT NOT NULL
        CHECK (length(semantic_sha256) = 64 AND semantic_sha256 NOT GLOB '*[^0-9a-f]*'),
    status TEXT NOT NULL
        CHECK (status IN ('vectorized', 'partial-vectorized', 'zero-signature')),
    functions_total INTEGER NOT NULL CHECK (functions_total >= 0),
    functions_eligible INTEGER NOT NULL CHECK (functions_eligible >= 0),
    signatures_emitted INTEGER NOT NULL CHECK (signatures_emitted >= 0),
    callgraph_edges INTEGER NOT NULL CHECK (callgraph_edges >= 0),
    functions_flagged INTEGER NOT NULL CHECK (functions_flagged >= 0),
    function_errors INTEGER NOT NULL CHECK (function_errors >= 0),
    PRIMARY KEY (asset_id, program_key),
    UNIQUE (asset_id, domain_path),
    UNIQUE (
        asset_id,
        program_key,
        profile_id,
        executable_md5,
        semantic_sha256
    ),
    FOREIGN KEY (asset_id, profile_id) REFERENCES bsim_asset(asset_id, profile_id),
    CHECK (functions_total >= functions_eligible),
    CHECK (functions_eligible >= signatures_emitted),
    CHECK (functions_eligible = signatures_emitted + function_errors),
    CHECK (signatures_emitted >= functions_flagged),
    CHECK (
        (status = 'vectorized' AND signatures_emitted > 0 AND
            function_errors = 0 AND xml_member_sha256 IS NOT NULL) OR
        (status = 'partial-vectorized' AND signatures_emitted > 0 AND
            function_errors > 0 AND xml_member_sha256 IS NOT NULL) OR
        (status = 'zero-signature' AND
            functions_eligible = 0 AND
            signatures_emitted = 0 AND
            function_errors = 0 AND
            xml_member_sha256 IS NULL)
    )
) STRICT, WITHOUT ROWID;

CREATE INDEX bsim_program_md5 ON bsim_program(executable_md5);
CREATE INDEX bsim_program_semantic ON bsim_program(executable_md5, semantic_sha256);

CREATE TABLE bsim_function_omission (
    asset_id TEXT NOT NULL,
    program_key TEXT NOT NULL,
    function_name TEXT NOT NULL CHECK (length(function_name) > 0),
    function_address TEXT NOT NULL
        CHECK (
            length(function_address) = 16 AND
            function_address NOT GLOB '*[^0-9a-f]*'
        ),
    reason TEXT NOT NULL
        CHECK (reason = 'ghidra-vectorless-primary-descriptor'),
    PRIMARY KEY (asset_id, program_key, function_name, function_address),
    FOREIGN KEY (asset_id, program_key)
        REFERENCES bsim_program(asset_id, program_key)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER bsim_function_omission_requires_partial_program
BEFORE INSERT ON bsim_function_omission
WHEN NOT EXISTS (
    SELECT 1
    FROM bsim_program AS program
    WHERE program.asset_id = NEW.asset_id
      AND program.program_key = NEW.program_key
      AND program.status = 'partial-vectorized'
)
BEGIN
    SELECT RAISE(ABORT, 'BSim omission requires a partial-vectorized Program');
END;

-- executable_md5 is required by Ghidra's XML/database format.  It is not an
-- integrity identifier: input_sha256 and semantic_sha256 are the independent
-- cryptographic identities, and import preflight must quarantine one MD5 that
-- maps to different values in either field.

CREATE TABLE catalogue_seal (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    sealed_at TEXT NOT NULL,
    builder_id TEXT NOT NULL,
    builder_sha256 TEXT NOT NULL
        CHECK (length(builder_sha256) = 64 AND builder_sha256 NOT GLOB '*[^0-9a-f]*'),
    content_manifest_sha256 TEXT NOT NULL
        CHECK (
            length(content_manifest_sha256) = 64 AND
            content_manifest_sha256 NOT GLOB '*[^0-9a-f]*'
        )
) STRICT;

-- Seal-time reconciliation makes the aggregate catalogue rows independently
-- checkable instead of trusting a writer's counts.
CREATE TRIGGER catalogue_seal_requires_complete_assets
BEFORE INSERT ON catalogue_seal
WHEN (SELECT count(*) FROM catalogue) != 1 OR
     (SELECT count(*) FROM source_cell) !=
        (SELECT expected_source_cells FROM catalogue WHERE singleton = 1) OR EXISTS (
    SELECT 1
    FROM bsim_asset AS asset
    WHERE asset.programs_expected != (
            SELECT count(*) FROM bsim_program AS program
            WHERE program.asset_id = asset.asset_id
        )
       OR asset.programs_vectorized != (
            SELECT count(*) FROM bsim_program AS program
            WHERE program.asset_id = asset.asset_id
              AND program.status IN ('vectorized', 'partial-vectorized')
        )
       OR asset.programs_zero_signature != (
            SELECT count(*) FROM bsim_program AS program
            WHERE program.asset_id = asset.asset_id
              AND program.status = 'zero-signature'
        )
       OR asset.functions_total != (
            SELECT coalesce(sum(program.functions_total), 0)
            FROM bsim_program AS program
            WHERE program.asset_id = asset.asset_id
        )
       OR asset.functions_eligible != (
            SELECT coalesce(sum(program.functions_eligible), 0)
            FROM bsim_program AS program
            WHERE program.asset_id = asset.asset_id
        )
       OR asset.signatures_emitted != (
            SELECT coalesce(sum(program.signatures_emitted), 0)
            FROM bsim_program AS program
            WHERE program.asset_id = asset.asset_id
        )
       OR asset.callgraph_edges != (
            SELECT coalesce(sum(program.callgraph_edges), 0)
            FROM bsim_program AS program
            WHERE program.asset_id = asset.asset_id
        )
       OR asset.functions_flagged != (
            SELECT coalesce(sum(program.functions_flagged), 0)
            FROM bsim_program AS program
            WHERE program.asset_id = asset.asset_id
        )
       OR asset.function_errors != (
            SELECT coalesce(sum(program.function_errors), 0)
            FROM bsim_program AS program
            WHERE program.asset_id = asset.asset_id
        )
       OR NOT EXISTS (
            SELECT 1 FROM bsim_asset_provenance AS provenance
            WHERE provenance.asset_id = asset.asset_id
        )
) OR EXISTS (
    SELECT 1
    FROM bsim_program AS program
    WHERE (
        program.status = 'partial-vectorized' AND
        program.function_errors != (
            SELECT count(*)
            FROM bsim_function_omission AS omission
            WHERE omission.asset_id = program.asset_id
              AND omission.program_key = program.program_key
        )
    ) OR (
        program.status != 'partial-vectorized' AND EXISTS (
            SELECT 1
            FROM bsim_function_omission AS omission
            WHERE omission.asset_id = program.asset_id
              AND omission.program_key = program.program_key
        )
    )
) OR EXISTS (
    SELECT 1
    FROM source_cell AS source
    WHERE NOT EXISTS (
        SELECT 1 FROM bsim_asset_provenance AS provenance
        WHERE provenance.source_cell_id = source.source_cell_id
    )
) OR EXISTS (
    SELECT 1
    FROM bsim_asset_provenance AS provenance
    JOIN source_cell AS source
      ON source.source_cell_id = provenance.source_cell_id
    JOIN bsim_program AS program
      ON program.asset_id = provenance.asset_id
    WHERE program.language_id != source.language_id
       OR program.compiler_spec_id != source.compiler_spec_id
)
BEGIN
    SELECT RAISE(ABORT, 'incomplete or unreconciled BSim asset catalogue');
END;


-- Rows are append-only while a catalogue is built.  Inserting the one seal row
-- blocks further inserts too.  Work state and leases belong in a separate
-- operational backfill ledger, never in this file.
CREATE TRIGGER catalogue_no_update BEFORE UPDATE ON catalogue
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER catalogue_no_delete BEFORE DELETE ON catalogue
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER catalogue_no_insert_after_seal BEFORE INSERT ON catalogue
WHEN EXISTS (SELECT 1 FROM catalogue_seal)
BEGIN SELECT RAISE(ABORT, 'sealed BSim catalogue'); END;

CREATE TRIGGER artifact_object_no_update BEFORE UPDATE ON artifact_object
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER artifact_object_no_delete BEFORE DELETE ON artifact_object
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER artifact_object_no_insert_after_seal BEFORE INSERT ON artifact_object
WHEN EXISTS (SELECT 1 FROM catalogue_seal)
BEGIN SELECT RAISE(ABORT, 'sealed BSim catalogue'); END;

CREATE TRIGGER bsim_profile_no_update BEFORE UPDATE ON bsim_profile
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER bsim_profile_no_delete BEFORE DELETE ON bsim_profile
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER bsim_profile_no_insert_after_seal BEFORE INSERT ON bsim_profile
WHEN EXISTS (SELECT 1 FROM catalogue_seal)
BEGIN SELECT RAISE(ABORT, 'sealed BSim catalogue'); END;

CREATE TRIGGER source_cell_no_update BEFORE UPDATE ON source_cell
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER source_cell_no_delete BEFORE DELETE ON source_cell
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER source_cell_no_insert_after_seal BEFORE INSERT ON source_cell
WHEN EXISTS (SELECT 1 FROM catalogue_seal)
BEGIN SELECT RAISE(ABORT, 'sealed BSim catalogue'); END;

CREATE TRIGGER bsim_asset_no_update BEFORE UPDATE ON bsim_asset
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER bsim_asset_no_delete BEFORE DELETE ON bsim_asset
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER bsim_asset_no_insert_after_seal BEFORE INSERT ON bsim_asset
WHEN EXISTS (SELECT 1 FROM catalogue_seal)
BEGIN SELECT RAISE(ABORT, 'sealed BSim catalogue'); END;

CREATE TRIGGER bsim_asset_provenance_no_update BEFORE UPDATE ON bsim_asset_provenance
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER bsim_asset_provenance_no_delete BEFORE DELETE ON bsim_asset_provenance
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER bsim_asset_provenance_no_insert_after_seal
BEFORE INSERT ON bsim_asset_provenance
WHEN EXISTS (SELECT 1 FROM catalogue_seal)
BEGIN SELECT RAISE(ABORT, 'sealed BSim catalogue'); END;

CREATE TRIGGER bsim_program_no_update BEFORE UPDATE ON bsim_program
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER bsim_program_no_delete BEFORE DELETE ON bsim_program
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER bsim_program_no_insert_after_seal BEFORE INSERT ON bsim_program
WHEN EXISTS (SELECT 1 FROM catalogue_seal)
BEGIN SELECT RAISE(ABORT, 'sealed BSim catalogue'); END;

CREATE TRIGGER bsim_function_omission_no_update
BEFORE UPDATE ON bsim_function_omission
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER bsim_function_omission_no_delete
BEFORE DELETE ON bsim_function_omission
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue'); END;
CREATE TRIGGER bsim_function_omission_no_insert_after_seal
BEFORE INSERT ON bsim_function_omission
WHEN EXISTS (SELECT 1 FROM catalogue_seal)
BEGIN SELECT RAISE(ABORT, 'sealed BSim catalogue'); END;

CREATE TRIGGER catalogue_seal_no_update BEFORE UPDATE ON catalogue_seal
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue seal'); END;
CREATE TRIGGER catalogue_seal_no_delete BEFORE DELETE ON catalogue_seal
BEGIN SELECT RAISE(ABORT, 'immutable BSim catalogue seal'); END;
