# FID production repeatability and project viability

This study asks whether a Ghidra Function ID (FID) database can be rebuilt from
fixed inputs with the same matching-relevant contents, and what the answer means
for FIDB Factory as a whole.

## Verdict: conditional GO

FID remains viable as a **precision-oriented, versioned, provenance-bound
signal**. It is already producing useful matches. The project is not viable if
its contract requires exhaustive library-code coverage, interprets a no-match as
evidence that a library is absent, or promises deterministic regeneration from
source or object files.

![Project viability evidence boundary](figures/project-viability-evidence-boundary.png)

That distinction is the practical outcome of the study:

- **GO:** use FID as one strong attribution signal; publish measured precision,
  recall, ambiguity and abstention by route; retain and deploy exact sealed
  database artifacts; expand coverage with qualified variants and reference
  forms.
- **NO-GO:** claim complete detection; treat missing matches as negative proof;
  admit a database from counts or container hashes; discard an admitted artifact
  on the assumption that it can later be rebuilt identically.

The observed non-repeatability does not show that all builds lose library code,
or even that downstream matches differ. It shows that fresh analysis can change
the exported signature population while counts remain fixed. The pilot did not
measure the relationship-complete database (L4), native query decisions (L6), or
truth-qualified precision and recall (L7), so those stronger questions remain
open.

## Headline findings

| Finding | Result |
|---|---:|
| Fresh Expat analyses from the same eight objects | 8/8 distinct tuple populations |
| Expat pairwise tuple-set Jaccard | 78.616%–95.862% |
| Fresh analyses of isolated `xmltok.o` | 3/3 distinct tuple populations |
| Frozen-project FID populations | 10/10 identical complete ledgers |
| Frozen-project serialized `.fidb` / `.fidbf` files | 10/10 distinct / 10/10 distinct |
| MIPS companion negative-control ledgers | 10/10 identical |
| Verified two-thread `xmltok.o` analyses | 3/3 distinct and slower |

![L3 repeatability by cohort](figures/l3-repeatability-by-cohort.png)

All eight Expat runs reported the same `342 attempted / 307 added / 35
excluded` counts and 284 unique five-field tuples. Counts therefore concealed a
real difference. Three isolated `xmltok.o` runs likewise retained the same
`110 / 97 / 13` counts and 89 unique tuples while their populations changed.

When one already-analyzed Expat project was deep-copied for each trial, the full
307-row, seven-field ledger was byte-identical in ten fresh JVMs. The serialized
containers still changed every time. For this fixture, that localizes the
observed exported-tuple drift upstream to import or analysis, and separately
establishes that packed bytes are not a semantic-equivalence measure.

Reducing Ghidra's analysis pool did not solve the problem. A verified two-thread
configuration still produced three different tuple populations and was much
slower. A one-thread analysis exceeded the six-minute cutoff; only the
population-only one-thread setting produced a complete, independently verified
receipt.

## What this means for missing library code

Some false negatives should be treated as a normal system state, not as an
exception that can be designed away by repeatability alone. Code can be absent
from the reference corpus, recovered differently, excluded from FID, unhashable,
changed by compilation, ambiguous, or below a matching threshold. Earlier
truth-based studies already measured incomplete eligibility and recall even when
repeat-arm hashes were perfectly retained.

There is also bounded evidence of substantial utility: the tracked
[C10 comparison receipt](../../validation/evidence/c10-reference-form-comparison-v1.json)
records 91.4634% recall and 99.0392% precision for the linked synthetic harness,
with 96.4184% truth coverage. Those figures are specific to that frozen fixture
and do not transfer automatically, but they demonstrate both sides of the
verdict: useful high-precision recovery and measurable incompleteness.

The project can still be valuable if it exposes that uncertainty. A match can be
useful evidence; a no-match must remain **unknown**, not **not present**. The
right product is a detector with calibrated coverage and abstention, backed by a
versioned corpus—not an oracle of completeness.

## Production consequence

The production-safe containment available now is to preserve and reuse the exact
immutable admitted artifact set: `.fidb`, `.fidbf`, manifests, seals and
provenance. A later fresh analysis is a new candidate and must pass independent
quality gates. A frozen analyzed project is valuable forensic evidence and was a
fast, tuple-stable regeneration source for this fixture, but it is not yet a
relationship-complete or query-qualified substitute for the admitted artifacts.

Qualification should separate four questions:

1. Were the exact declared inputs repeated?
2. Did the signature population repeat?
3. Did relationship-complete native FID behavior and query decisions repeat?
4. Did the candidate meet an independent precision/recall floor?

The first two are partly answered here. The third and fourth are not.

## Contents

| Path | Purpose |
|---|---|
| [`doc/STUDY.md`](doc/STUDY.md) | Full result, viability analysis and operating recommendation |
| [`doc/references.md`](doc/references.md) | Official documentation, source review and related public work |
| [`protocol/METHOD.md`](protocol/METHOD.md) | Measurement and interpretation contract |
| [`protocol/executed-design.json`](protocol/executed-design.json) | Machine-readable executed design and exact summary statistics |
| [`notebook/FID_Production_Repeatability_Study.ipynb`](notebook/FID_Production_Repeatability_Study.ipynb) | Executed presentation notebook derived from the frozen design |
| [`figures/`](figures/) | Headline repeatability and evidence-boundary figures |
| [`data/canonical/`](data/canonical/) | Run/cohort summaries, every L3 pair, incomplete attempts and structured result |
| [`data/evidence/signatures/`](data/evidence/signatures/) | Fifteen deduplicated exact ledgers covering 34 primary runs for offline L3 recomputation |
| [`provenance/`](provenance/) | Evidence identities and compact-release manifest |
| [`analysis/`](analysis/) | Canonical release verifier and deterministic presentation builder |
| [`requirements.txt`](requirements.txt) | Pinned presentation-build dependency |
| [`data/README.md`](data/README.md) | Evidence locations, fields, boundaries and retention status |
| [`reproduction/README.md`](reproduction/README.md) | Verification and rerun instructions |
| [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) | Third-party software and source notices |

The detailed working reports are
[`fid-production-repeatability-study.md`](../../docs/research/fid-production-repeatability-study.md)
and
[`fid-production-repeatability-pilot-2026-10-03.md`](../../docs/research/fid-production-repeatability-pilot-2026-10-03.md).
The compact machine-readable receipt is
[`fid-production-repeatability-pilot-2026-10-03.toml`](../../benchmarks/fid-production-repeatability-pilot-2026-10-03.toml).

Verify the embedded L3 evidence and presentation artifacts without the ignored
runtime packet:

```bash
python3 studies/fid-production-repeatability/analysis/verify_release.py \
  --embedded-only
python3 studies/fid-production-repeatability/analysis/build_notebook.py --check
```

In the original workspace, running `verify_release.py` without
`--embedded-only` performs the stronger rebuild from retained raw receipts and
ledgers.

## Evidence boundary

This is a bounded diagnostic study, not a production admission authority. The
primary unstable fixture is Expat 2.8.4 on one Linux x86-64/GCC/O2 route; the
stable contrast is one Protobuf MIPS object run through a companion oracle. The
study does not estimate a universal instability rate.

The full Expat diagnostic imported fixed objects under their unnumbered
basenames, whereas production normally uses numbered staging names. Fixed-input
validity within the pilot is unaffected, but this was not an exact replay of
every production-path detail.

Query-side fresh-analysis repeatability was not tested. Retaining an admitted
reference artifact contains producer regeneration risk; it does not by itself
contain variability introduced when a target binary is freshly analyzed.

The local raw packet is retained under
`var/diagnostics/fid-repeatability-pilot-20261003/` and is intentionally ignored
runtime state. The Git worktree was already dirty, and the diagnostic harness
evolved additively during execution. The FID producer path stayed at its recorded
hash, but final diagnostic-script hashes do not identify every early executed
snapshot. See the method and data guides before treating the package as a clean
commit replay authority.
