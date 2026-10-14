-- Immutable import catalogue for one materialized Ghidra BSim database.
--
-- The portable evidence catalogue is sealed before query databases exist.  A
-- later PostgreSQL or H2 import therefore receives its own immutable sidecar
-- which binds the source evidence-catalogue bytes and exact profile.  Mutable
-- import attempts and index-building state do not belong here.

PRAGMA foreign_keys = ON;
PRAGMA application_id = 1112754503; -- ASCII "BSIG"
PRAGMA user_version = 1;

CREATE TABLE bsim_database_generation (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version TEXT NOT NULL
        CHECK (schema_version = 'fidb-bsim-database-generation/v1'),
    database_generation_id TEXT NOT NULL UNIQUE,
    evidence_catalogue_generation_id TEXT NOT NULL,
    evidence_catalogue_sha256 TEXT NOT NULL
        CHECK (
            length(evidence_catalogue_sha256) = 64 AND
            evidence_catalogue_sha256 NOT GLOB '*[^0-9a-f]*'
        ),
    profile_id TEXT NOT NULL,
    profile_sha256 TEXT NOT NULL
        CHECK (length(profile_sha256) = 64 AND profile_sha256 NOT GLOB '*[^0-9a-f]*'),
    compatibility_shard TEXT NOT NULL,
    backend TEXT NOT NULL CHECK (backend IN ('postgresql', 'h2-canary')),
    backend_version TEXT NOT NULL,
    logical_database_name TEXT NOT NULL,
    index_state TEXT NOT NULL CHECK (index_state IN ('built', 'not-applicable')),
    index_configuration_name TEXT NOT NULL,
    index_configuration_sha256 TEXT NOT NULL
        CHECK (
            length(index_configuration_sha256) = 64 AND
            index_configuration_sha256 NOT GLOB '*[^0-9a-f]*'
        ),
    lsh_k INTEGER NOT NULL CHECK (lsh_k > 0),
    lsh_l INTEGER NOT NULL CHECK (lsh_l > 0),
    source_asset_count INTEGER NOT NULL CHECK (source_asset_count > 0),
    source_vectorized_program_count INTEGER NOT NULL
        CHECK (source_vectorized_program_count > 0),
    imported_program_count INTEGER NOT NULL CHECK (imported_program_count > 0),
    aliased_program_count INTEGER NOT NULL CHECK (aliased_program_count >= 0),
    imported_signature_count INTEGER NOT NULL CHECK (imported_signature_count > 0),
    vector_hash_collision_count INTEGER NOT NULL CHECK (vector_hash_collision_count = 0),
    executable_md5_conflict_count INTEGER NOT NULL CHECK (executable_md5_conflict_count = 0),
    receipt_sha256 TEXT NOT NULL
        CHECK (length(receipt_sha256) = 64 AND receipt_sha256 NOT GLOB '*[^0-9a-f]*'),
    receipt_object_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    CHECK (
        source_vectorized_program_count =
        imported_program_count + aliased_program_count
    ),
    CHECK (
        (backend = 'postgresql' AND index_state = 'built') OR
        (backend = 'h2-canary' AND index_state = 'not-applicable')
    )
) STRICT;

CREATE TABLE bsim_database_program_member (
    asset_id TEXT NOT NULL,
    program_key TEXT NOT NULL,
    executable_md5 TEXT NOT NULL
        CHECK (length(executable_md5) = 32 AND executable_md5 NOT GLOB '*[^0-9a-f]*'),
    semantic_sha256 TEXT NOT NULL
        CHECK (length(semantic_sha256) = 64 AND semantic_sha256 NOT GLOB '*[^0-9a-f]*'),
    signatures_emitted INTEGER NOT NULL CHECK (signatures_emitted > 0),
    disposition TEXT NOT NULL
        CHECK (disposition IN ('imported', 'provenance-alias')),
    canonical_asset_id TEXT NOT NULL,
    canonical_program_key TEXT NOT NULL,
    PRIMARY KEY (asset_id, program_key),
    CHECK (
        (disposition = 'imported' AND
            asset_id = canonical_asset_id AND
            program_key = canonical_program_key) OR
        (disposition = 'provenance-alias' AND
            (asset_id != canonical_asset_id OR
             program_key != canonical_program_key))
    )
) STRICT, WITHOUT ROWID;

-- Ghidra keys executables by MD5.  Exactly one occurrence is imported; exact
-- semantic duplicates remain as provenance aliases.
CREATE UNIQUE INDEX bsim_database_one_import_per_executable
ON bsim_database_program_member(executable_md5)
WHERE disposition = 'imported';

CREATE TRIGGER bsim_database_alias_requires_canonical
BEFORE INSERT ON bsim_database_program_member
WHEN NEW.disposition = 'provenance-alias' AND NOT EXISTS (
    SELECT 1
    FROM bsim_database_program_member AS canonical
    WHERE canonical.asset_id = NEW.canonical_asset_id
      AND canonical.program_key = NEW.canonical_program_key
      AND canonical.executable_md5 = NEW.executable_md5
      AND canonical.semantic_sha256 = NEW.semantic_sha256
      AND canonical.signatures_emitted = NEW.signatures_emitted
      AND canonical.disposition = 'imported'
)
BEGIN
    SELECT RAISE(ABORT, 'BSim alias lacks exact canonical imported Program');
END;

CREATE TABLE database_generation_seal (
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

CREATE TRIGGER database_generation_seal_requires_reconciliation
BEFORE INSERT ON database_generation_seal
WHEN (SELECT count(*) FROM bsim_database_generation) != 1 OR EXISTS (
    SELECT 1
    FROM bsim_database_generation AS generation
    WHERE generation.source_asset_count != (
            SELECT count(DISTINCT member.asset_id)
            FROM bsim_database_program_member AS member
        )
       OR generation.source_vectorized_program_count != (
            SELECT count(*) FROM bsim_database_program_member
        )
       OR generation.imported_program_count != (
            SELECT count(*) FROM bsim_database_program_member
            WHERE disposition = 'imported'
        )
       OR generation.aliased_program_count != (
            SELECT count(*) FROM bsim_database_program_member
            WHERE disposition = 'provenance-alias'
        )
       OR generation.imported_signature_count != (
            SELECT coalesce(sum(signatures_emitted), 0)
            FROM bsim_database_program_member
            WHERE disposition = 'imported'
        )
)
BEGIN
    SELECT RAISE(ABORT, 'unreconciled BSim database generation');
END;

CREATE TRIGGER bsim_database_generation_no_update
BEFORE UPDATE ON bsim_database_generation
BEGIN SELECT RAISE(ABORT, 'immutable BSim database generation'); END;
CREATE TRIGGER bsim_database_generation_no_delete
BEFORE DELETE ON bsim_database_generation
BEGIN SELECT RAISE(ABORT, 'immutable BSim database generation'); END;
CREATE TRIGGER bsim_database_generation_no_insert_after_seal
BEFORE INSERT ON bsim_database_generation
WHEN EXISTS (SELECT 1 FROM database_generation_seal)
BEGIN SELECT RAISE(ABORT, 'sealed BSim database generation'); END;

CREATE TRIGGER bsim_database_program_member_no_update
BEFORE UPDATE ON bsim_database_program_member
BEGIN SELECT RAISE(ABORT, 'immutable BSim database generation'); END;
CREATE TRIGGER bsim_database_program_member_no_delete
BEFORE DELETE ON bsim_database_program_member
BEGIN SELECT RAISE(ABORT, 'immutable BSim database generation'); END;
CREATE TRIGGER bsim_database_program_member_no_insert_after_seal
BEFORE INSERT ON bsim_database_program_member
WHEN EXISTS (SELECT 1 FROM database_generation_seal)
BEGIN SELECT RAISE(ABORT, 'sealed BSim database generation'); END;

CREATE TRIGGER database_generation_seal_no_update
BEFORE UPDATE ON database_generation_seal
BEGIN SELECT RAISE(ABORT, 'immutable BSim database generation seal'); END;
CREATE TRIGGER database_generation_seal_no_delete
BEFORE DELETE ON database_generation_seal
BEGIN SELECT RAISE(ABORT, 'immutable BSim database generation seal'); END;
