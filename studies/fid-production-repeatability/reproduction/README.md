# Verification and rerun guide

Run commands from the repository root. Verification is read-only apart from
normal Python cache files. Rerunning an oracle creates new diagnostic output but
does not arm or modify the production coordinator.

## Requirements

- the repository Python environment at `.venv`;
- Ghidra 12.1.2 DEV at the installation resolved by the project;
- PyGhidra 3.1.0 and Java 21.0.11 for a close runtime rerun; and
- the retained local packet under
  `var/diagnostics/fid-repeatability-pilot-20261003/` for a full raw-evidence
  rebuild or new Ghidra trials.
- Python 3 with Matplotlib for deterministic presentation-artifact verification.

The presentation dependency is pinned in `requirements.txt`; offline L3
verification uses the Python standard library and the exact vendored
`reproduction/fid_reproducibility.py`. The checked presentation artifacts were
verified with Matplotlib 3.11.2.

A different Ghidra, Java, language implementation or producer revision is a new
sensitivity experiment, not an exact repeat of the historical pilot.

## Validate compact files and diagnostic code

```bash
.venv/bin/python -m json.tool \
  studies/fid-production-repeatability/protocol/executed-design.json >/dev/null

.venv/bin/python -c \
  "import pathlib,tomllib; tomllib.loads(pathlib.Path('benchmarks/fid-production-repeatability-pilot-2026-10-03.toml').read_text())"

python3 studies/fid-production-repeatability/analysis/verify_release.py \
  --embedded-only

.venv/bin/python -m unittest \
  tests.test_fid_reproducibility \
  tests.test_fid_build_object_set_oracle \
  tests.test_fid_population_only_oracle

.venv/bin/python -m unittest discover \
  -s studies/fid-production-repeatability/tests \
  -p 'test_*.py'

python3 studies/fid-production-repeatability/analysis/build_notebook.py \
  --check
```

The tests cover malformed ledgers, set-versus-multiset drift, full-row-only
drift, container-only drift, result-to-ledger binding, bounded examples, object
manifest validation, safe project copying, tree hashing and final JVM-argument
ordering.

The embedded-only verifier checks all 15 deterministic gzip ledgers, maps them to
34 completed primary trials, recomputes the 124-row L3 pair table and verifies
cohort L3 metrics. It can run from a copied study without `var/` or repository
source.

In the original workspace, perform the stronger rebuild from raw receipts and
ledgers with:

```bash
.venv/bin/python \
  studies/fid-production-repeatability/analysis/verify_release.py
```

Counts and `.fidb`/`.fidbf` identities are receipt/manifest-backed in the offline
capsule; raw containers, result receipts, objects, Ghidra projects and logs remain
external.

## Recompute a retained comparison

For example, compare three default-pool isolated `xmltok.o` trials:

```bash
xmltok_root=var/diagnostics/fid-repeatability-pilot-20261003/xmltok-isolated-core4

.venv/bin/python scripts/compare_fid_signature_ledgers.py \
  --label trial-01 --label trial-02 --label trial-03 \
  --result "$xmltok_root/trial-01" \
  --result "$xmltok_root/trial-02" \
  --result "$xmltok_root/trial-03" \
  "$xmltok_root/trial-01/signatures.jsonl" \
  "$xmltok_root/trial-02/signatures.jsonl" \
  "$xmltok_root/trial-03/signatures.jsonl"
```

The comparator verifies that each supplied result receipt binds its corresponding
ledger before computing set, multiset, full-row, count and container comparisons.

## Run one fresh full-Expat diagnostic trial

The oracle requires a nonexistent output directory. The following uses a new
child of a temporary directory and does not touch retained evidence:

```bash
trial_parent="$(mktemp -d)"

LC_ALL=C TZ=UTC .venv/bin/python \
  scripts/fid_build_object_set_oracle.py \
  var/diagnostics/fid-repeatability-pilot-20261003/input/objects.json \
  "$trial_parent/expat-trial" \
  --language x86:LE:64:default \
  --compiler-spec gcc \
  --analysis-policy ghidra-fid-safe-analysis-v1 \
  --diagnostic-policy ghidra-default-diagnostics-v1 \
  --emit-comparison-artifacts
```

Do not infer an effective core setting from `JAVA_TOOL_OPTIONS`. If a diagnostic
pool override is being tested, append it after Ghidra's launcher defaults and
verify the recorded property and pool size:

```bash
trial_parent="$(mktemp -d)"

LC_ALL=C TZ=UTC .venv/bin/python \
  scripts/fid_build_object_set_oracle.py \
  var/diagnostics/fid-repeatability-pilot-20261003/input/xmltok.json \
  "$trial_parent/xmltok-pool2" \
  --language x86:LE:64:default \
  --compiler-spec gcc \
  --analysis-policy ghidra-fid-safe-analysis-v1 \
  --diagnostic-policy ghidra-default-diagnostics-v1 \
  --emit-comparison-artifacts \
  --vm-arg=-Dcpu.core.override=2
```

An override is diagnostic evidence, not a production policy change.

## Repeat population from the frozen project

Never open or populate from retained source evidence in place. The oracle first
deep-copies the project and verifies that the source tree did not change:

```bash
trial_parent="$(mktemp -d)"

LC_ALL=C TZ=UTC .venv/bin/python \
  scripts/fid_population_only_oracle.py \
  var/diagnostics/fid-repeatability-pilot-20261003/expat-fixed-object-set/trial-01/project \
  fid_build_object_set_oracle \
  "$trial_parent/expat-population" \
  --library expat \
  --version 2.8.4 \
  --variant baseline_o2 \
  --language x86:LE:64:default \
  --object-manifest \
    var/diagnostics/fid-repeatability-pilot-20261003/input/objects.json
```

## Interpretation boundary

A rerun can reproduce or challenge the L3 findings. It cannot establish L4, L6
or L7 equivalence because the present evidence schema does not contain complete
relationships, native query decisions or independent truth. Those require the
next-stage study described in [`../doc/STUDY.md`](../doc/STUDY.md).

Reference-artifact retention also does not answer query-side repeatability. A
complete follow-up should query every reference candidate with identical frozen
query projects, then hold one reference artifact fixed while freshly analyzing
the same target inputs in repeated isolated runs.

The historical means exclude JVM startup. New end-to-end timing should be recorded
under a separate field rather than compared silently with `wall_time_ns`.
