# Database export

**Operations → Export (panel 14)** previews and builds the current portable C10
research release. Its reviewed authority is
`export/c10-fidbf-v1.toml`; the same preview and build operations are available
from the console:

```bash
uv run fidb-poc export preview --project-root .
uv run fidb-poc export safeguard --project-root .
uv run fidb-poc export build --project-root .
```

Preview is read-only. Safeguard becomes available only after all 2,220 exact
C10 identities are sealed and the active ledger is idle. It verifies every raw
FIDBF digest, takes a consistent coordinator-ledger snapshot, and writes an
exact identity/artifact/seal receipt under `artifacts/exports/safeguards/`.
The retention authority already preserves source attempts until lane import.
Build remains disabled unless that safeguard receipt matches the current
population and retention authority, all 2,220 exact C10
library/route/treatment identities have a readable sealed `.fidbf`, the
ten-owner hash-quality generation passes SQLite integrity checks, and the
compatibility authority and validation report exist. Historical retries are
not counted as width: the newest completed seal supplies the one exported file
for an exact identity, while duplicate rows remain in the coordinator ledger.

The direct-use C10 package contains:

- 2,220 raw `.fidbf` files under `fidbf/`;
- `index/catalogue.sqlite3`, mapping each packaged file to library, route,
  treatment, source, toolchain, Ghidra language/compiler specification,
  coordinator job, provenance seal and SHA-256;
- `index/cell-coverage-matrix.csv`, a generated wide matrix with one library
  release per row and one route/treatment identity per build column. Cells are
  `BUILT`, `N/A` under the reviewed applicability authority, or `MISSING` when
  expected evidence is absent;
- a consistent SQLite snapshot of the current versioned cross-library
  hash-quality evidence at `index/hash-quality.sqlite3`;
- the C10 archive-plus-linked validation report and lane registry;
- `manifest.md`, a human-readable inventory of libraries, versions, execution
  variants, database files and their table/column structure;
- `evidence/source-safeguard.json`, binding the package to the verified source
  population and the separately retained coordinator-ledger snapshot;
- `release.toml`, `README.md` and member-level `checksums.sha256`.

The output is `artifacts/exports/fidb-c10-fidbf-v1.tar.zst`, with an adjacent
archive checksum. Packaging uses stable member order and metadata. The evidence
completion timestamp is used as the release timestamp, so rebuilding from
unchanged inputs produces the same bytes. The builder verifies every FIDBF
against its ledger digest, snapshots and checks SQLite, tests the zstd stream,
and reopens the tar member list before atomically replacing the final package.
The matrix is regenerated during every build from the exact expected identity
set and sealed artifact population; it is never maintained by hand. Because
release construction is fail-closed on expected identities, a completed package
normally has zero `MISSING` cells.

This is a usable raw-FIDBF research bundle for downstream integration work. It is
not the later admitted lane-pack publication boundary: sealed per-cell FIDBFs,
immutable lane generations and analyst-admitted lane packs remain distinct.
Accordingly, the direct-use export does not run the future queue-to-lane
importer and does not activate or publish a database for consumers. Those are
separate, explicit later operations.

## Required release contract

1. Import relationship-complete sealed attempts into immutable lane
   generations, following
   [`lane-databases.md`](../architecture/lane-databases.md).
2. Select exact generation IDs without mutating their contents.
3. Include `lanes/registry.toml` and the Ghidra/FID compatibility policy needed
   to resolve broad lanes to exact sublanes.
4. Include source, compiler, toolchain, treatment, analysis-policy and seal
   provenance with content digests.
5. Include the selected versioned hash-discrimination/noise overlay as a
   sidecar. Do not copy changing HDI values into an immutable lane generation.
6. Write a release manifest that binds every component path, byte count,
   SHA-256, schema version and generation ID.
7. Reopen the packaged databases and compare representative queries with their
   source generations before publication.
8. Keep publication and consumer activation explicit and reversible.

## Configuration boundary

The exporter is driven by `export/c10-fidbf-v1.toml`. It names the exact source
pack, width authority, expected counts, ledger, sidecar authority, validation
report, compatibility registry, package paths, compression and verification
policy. Changing any of those choices requires a reviewed TOML change. The
builder never infers a different cohort or widens to arbitrary completed jobs.

The current multi-cohort authority is `export/c31-fidbf-v1.toml`. It combines
the original ten-library Cartesian width with the applicability-aware 21-library
campaign manifest. Every population group declares its source pack, exact
expected artifact count and either a width authority or a digest-bound campaign
manifest. The release is blocked unless all 5,646 identities resolve exactly,
all three seven-library validation reports and their aggregate confusion matrix
exist, and the hash-quality sidecar records all 31 owners. Use the same commands
with `--authority export/c31-fidbf-v1.toml`; the default remains the frozen C10
authority so existing automation cannot silently widen its export population.

The quality database is selected by an explicit authority path, then snapshotted
consistently at build time. Its exact generation digest is written into the
release manifest. This is intentional: validation generations can advance
without changing raw `.fidbf` bytes, and every export records which evidence
generation accompanied it.

## Current placement of hash-noise evidence

Noise is **not** embedded in Ghidra's `.fidb` files and it is not currently a
column in an experimental lane database.

- Each machine-validation run writes `hash-evidence.sqlite3`. Its
  `hash_summary` and `hash_signature_owner` tables preserve complete-signature
  outcomes and many-to-many ownership. Its `hash_component_noise`,
  `hash_component_owner` and `hash_component_library` tables preserve separate
  full-hash and specific-hash populations. These tables feed the population and
  false-positive-concentration views in the validation UI.
- `artifacts/hash-discrimination/corpus-index-v2.sqlite3` is the incremental
  cross-batch sidecar. `signature` contains the complete compatibility-scoped
  signature, `signature_owner` links a signature to every library-release
  owner, `signature_state` accumulates owner prevalence and TP/FP/FN evidence,
  and `corpus_generation` makes each admitted batch reproducible.
- The HDI/noise-score formula and reason vocabulary are specified by
  `validation/hash-discrimination.toml`, but numerical per-signature HDI,
  noise-risk and reason rows have not yet been fit. The current corpus sidecar
  is evidence from which those values can be derived; it is not yet the final
  consumer scoring table.

The consumer join key is:

```text
compatibility scope + Ghidra language ID + full hash + specific hash
+ specific-hash additional size + code-unit size
```

This keeps one signature linked to any number of libraries without duplicating
the signature row.

This is row-level deduplication, not several database records pointing to one
`.fidb` file. In the experimental compact lane store, one `compact_signature`
row is referenced by every matching `signature_occurrence`; each occurrence
then resolves through its `build_variant` to the original library release and
provenance. The indexed reverse path is therefore explicit:

```text
signature -> occurrences -> build variants -> library releases/families
```

Native `.fidb` projection is a separate compatibility/output step and may need
to repeat records in the form Ghidra expects. The quality sidecar exists because
noise evidence and scores evolve with every validation cohort, while a released
lane generation and its native projection must remain immutable—not because
reverse ownership is inherently difficult.

## Recommended consumer sidecar

Do not alter Ghidra's native `.fidb` schema to carry changing validation
measurements. Export one compact, read-only SQLite quality sidecar beside the
native databases, containing at least:

- `score_generation`: method/config/code/evidence digests and cohort boundary;
- `signature_quality`: the complete key, HDI, noise risk, confidence, reason
  category, reason confidence and observed TP/FP/FN/owner counts;
- `signature_owner`: the many-to-many library/release ownership links;
- `component_quality`: separate full-hash and specific-hash prevalence and
  false-positive contribution;
- `metadata`: schema, compatibility, source corpus generation and checksums.

A downstream consumer can then take the hashes exposed by a FID match,
look up one complete-signature row, show its relative noise and owners, and use
the score as evidence quality without changing Ghidra's matching database. A
small integration helper or documented SQL view should ship with the bundle so
consumers do not have to reconstruct the join or scoring policy themselves.
