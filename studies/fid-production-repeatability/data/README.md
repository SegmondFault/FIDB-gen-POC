# Data guide

This study package deliberately separates compact study facts from local runtime
evidence.

## Compact, source-controlled evidence

The canonical data release contains:

- `canonical/run_summary.csv` — one sanitized row for each completed retained
  trial used by the release builder;
- `canonical/cohort_summary.csv` — recomputed cohort-level counts, layer status,
  tuple intersections/unions and pairwise distributions; and
- `canonical/pairwise_l3.csv` — all 124 within-cohort L3 pair comparisons;
- `canonical/incomplete_attempts.csv` — the censored one-thread attempt kept
  outside completed-run metrics; and
- `canonical/result.json` — the structured headline result and bounded
  conclusion used by the presentation notebook.

`evidence/signatures/` contains 15 deduplicated exact signature ledgers as
deterministic gzip files (`mtime=0`). Its `index.csv` maps those ledgers to all 34
completed primary runs. The identical MIPS and frozen-project repetitions share
payloads rather than storing redundant copies.

`../provenance/evidence_manifest.{csv,json}` binds the retained local inputs used
to build those files without embedding absolute host paths or raw databases.
`../provenance/release_manifest.json` binds the compact data and analysis files.
The canonical files are reproducibly generated and byte-verified by
`../analysis/build_release.py` and `../analysis/verify_release.py`.
The exact profiling implementation needed outside the parent repository is
vendored at `../reproduction/fid_reproducibility.py`.

The separate machine-readable executed design is
[`../protocol/executed-design.json`](../protocol/executed-design.json). It records
the fixed fixture identities, runtime, exact summary statistics, comparison
boundary, verdict and limitations.

The companion TOML receipt is retained at
[`../../../benchmarks/fid-production-repeatability-pilot-2026-10-03.toml`](../../../benchmarks/fid-production-repeatability-pilot-2026-10-03.toml).
It contains the per-arm ledger hashes and more detailed runtime and input fields.
The narrative pilot report is
[`../../../docs/research/fid-production-repeatability-pilot-2026-10-03.md`](../../../docs/research/fid-production-repeatability-pilot-2026-10-03.md).

The committed capsule can independently recompute L3 ledger profiles for all 34
primary runs, every pairwise comparison and the cohort intersections, unions and
Jaccards without the ignored runtime packet:

```bash
python3 analysis/verify_release.py --embedded-only
```

Run that command from the study root, or supply the script's `--study-root`
option. Counts and container identities remain backed by the sanitized receipt
and evidence-manifest fields; the capsule does not embed raw result receipts or
containers from which to derive them independently. In the original repository
workspace, `verify_release.py` without `--embedded-only` performs the stronger
raw-evidence rebuild.

## Retained local run packet

The per-run evidence is retained in the repository workspace at:

```text
var/diagnostics/fid-repeatability-pilot-20261003/
```

It includes, depending on the arm:

- fixed object manifests;
- per-trial `result.json` receipts;
- canonical `signatures.jsonl` ledgers;
- packed `.fidb` files;
- raw `.fidbf` files for the Expat object-set and population trials;
- isolated Ghidra projects and homes; and
- the partial one-thread timeout directory.

This directory is ignored runtime state, not a source deliverable. The compact
study embeds only the 15 deduplicated signature-ledger payloads needed for offline
L3 recomputation. Raw `.fidb`/`.fidbf` containers, Ghidra projects, result
receipts, logs, objects and homes remain external; a clone should not be assumed
to contain them. Preserve that packet under the project's supported retention
policy while the findings remain operationally relevant.

## Naming note

The full Expat diagnostic manifest records the eight original, unnumbered
basenames, unlike the numbered staging names normally used in production. The
bytes, order and names were fixed across diagnostic repeats, but this naming
difference means the packet is not an exact production-path replay. The isolated
object is staged as `0008-xmltok.o`. Both `xmltok` records bind the same
145,448-byte object with SHA-256
`5d1b926b0a247734d3ccfed1a961593fe403b79a8f76927354a6bda672e9d1cf`.
Do not join trials by the basename alone; use the content identity.

## Timing note

Each `wall_time_ns` interval begins after the JVM was started. It measures the
oracle's analysis or population work and requested exports, not total process,
queue or startup latency.

## Provenance note

The worktree was dirty before the experiment, and the diagnostic harness evolved
additively. The FID build path remained at its recorded SHA-256, but final
diagnostic hashes do not identify every early executed script snapshot. The
packet therefore supports a hash-bound forensic audit of its retained inputs and
outputs; it is not represented as a clean-commit, bit-for-bit replay capsule.

The MIPS negative control came from a companion oracle with an older result
schema. It has a canonical signature ledger and `.fidb`, but no raw `.fidbf` and
less runtime instrumentation than the Expat arms.

The incomplete one-thread analysis has no atomic result receipt. Its retained
861,044-byte, 6,230-line `application.log` (SHA-256
`115763b69ae88281df831ced764dd2f7487116ea357ebd5306fffa7ef24387f7`)
corroborates ongoing analysis for about 346 seconds before cutoff, but does not
seal the failed run's effective pool setting.

## Data not measured

No file in this pilot provides a complete native FID relationship graph, a frozen
native candidate/score decision ledger, or an independent truth table for the
queries. Consequently:

- L4 native semantic equality is unknown;
- L6 decision equality is unknown; and
- L7 coverage, precision and recall are unknown.

The tuple ledgers must not be relabeled as any of those stronger datasets.

Query-side fresh-analysis repeatability is also unmeasured. Exact retention of a
reference FID artifact contains reference regeneration risk, but cannot guarantee
that later analysis of a target binary recovers the same query program. Future L6
evidence must distinguish frozen query-project comparisons from repeated fresh
target analysis.
