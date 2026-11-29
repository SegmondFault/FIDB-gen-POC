# FID production repeatability, sensitivity, and recall

Status: retrospective study and prospective experiment design, 2026-10-03.

The first controlled fixed-input follow-up is recorded in
[`fid-production-repeatability-pilot-2026-10-03.md`](fid-production-repeatability-pilot-2026-10-03.md).
It localizes the Expat tuple drift to fresh analysis for the tested fixture:
ten fresh-JVM populations from one frozen analyzed project produced an identical
canonical ledger, while every serialized database remained byte-distinct.

This document is research guidance, not execution authority. It does not arm a
queue, admit a database, change a production policy, or claim that the
retrospective comparisons below are a controlled experiment. Retained artifacts
were read and compared without modifying coordinator state.

## Executive answer

The current evidence does not support a single statement such as “FID production
is deterministic” or “FID production is nondeterministic.” It supports five more
specific conclusions.

1. **Ghidra's primitive FID hash computation appears deterministic given the same
   analyzed `Program`, Ghidra/language/SLEIGH build, and loaded processor-specific
   instruction skippers.** The documented and implemented algorithm uses fixed
   full- and specific-hash rules, processes instructions in address order, and
   exposes no random input. No contrary public study was found.
2. **None of the retained paired audits examined was packed-file byte
   reproducible.** Packed `.fidb` files differed in every compared pair. Raw
   `.fidbf` files likewise differed in all 1,692 large-audit pairs and all fourteen
   exact main-tree pairs where that format was checked. Their byte hashes are
   container identities, not matching-equivalence identities.
3. **Some analyses with the same recorded object identities are not
   signature-population reproducible.** In the 1,692-cell paired audit, 28/1,122
   pairs with the same ordered logical object paths and seal-bound SHA-256 values
   had different canonical five-field FID tuple sets. Earlier OpenSSL SH4 and
   Expat repeats independently show the same class of problem.
4. **The observed incidence and the observed magnitude tell different stories.**
   In the paired audit, 4.91% of cells had tuple-set drift, but the micro-Jaccard
   similarity over all tuple populations was 99.8174%. Within the
   same-recorded-object subset, 2.50% of cells drifted while the aggregate
   micro-Jaccard was 99.9886%.
   Neither number can substitute for downstream outcome testing.
5. **Repeatability is not recall.** A database can reproduce exactly and still
   miss many true functions. The earlier sensitivity study reported 100% hash
   retention among functions hashable in both repeat arms, while only 70.72% of
   tracked macOS/ARM64 truth opportunities and 86.06% of Windows/x86-64 truth
   opportunities were hashable in both arms. In the C10 reference-form study,
   archive-only detector recall was 66.8553%; linked-only recall was 91.4634%
   with the query set held fixed.

### Whole-project viability

The evidence supports a **conditional go**, not a completeness claim. FIDB-gen
remains viable as an immutable, versioned reference-signal system that returns
useful positive evidence and can contribute to a wider detector. It is not
viable as a complete inventory of library code, as proof that an unmatched
function is not library code, or as a database that can be deterministically
regenerated from its recipe.

At corpus scale, the current system should be expected to leave some library code
unrecognized. That follows from measured sub-100% reference-form recall and from
separate recovery, hashability, variant-coverage, ambiguity, and threshold
boundaries even before repeatability is considered. The repeatability evidence
introduces an additional possible miss mechanism, but no retained study yet
measures its incremental effect on native FID decisions or truth-based recall.
It therefore does not prove that every binary has a miss or that every changing
tuple changes a match.

The project remains worth pursuing if success means independently measured
incremental detection value, explicit no-match/ambiguity, exact admitted-artifact
reuse, and complementary methods for the residual. It is a no-go if success
requires 100% coverage from FID alone or treats no-match as sound negative
evidence. L4 relationship, L6 frozen-query, and L7 all-truth/negative-corpus
gates are the next evidence needed to decide operational value rather than just
producer repeatability.

The production yardstick must therefore keep four independent questions visible:

- were the declared inputs and recorded object identities repeated;
- was the recovered FID signature population repeated;
- were the relationship-complete native FID semantics and decisions repeated;
- was the result good enough against independent truth?

Counts and packed-file digests alone answer none of the last three questions.
Consistent with the current thesis framing, the study keeps these raw,
interpretable measurements visible instead of collapsing them into a composite
reproducibility index.

## 1. Terminology and comparison layers

### 1.1 Sensitivity is not nondeterminism

The existing factor studies deliberately change compiler, optimisation, source
version, hardening, reference form, or recovery policy. Those are **sensitivity**
experiments. They tell us when another reference variant may be needed.

A repeatability experiment holds every declared input fixed and repeats the
operation. A difference under that contract is **observed non-repeatability**.
Calling it intrinsic nondeterminism requires stronger evidence: the producer
revision, exact tool installation, host and JVM state, object order, analysis
policy, and relevant hardware settings must also be bound. Several retained
comparisons do not bind all of those fields, so this document uses
“non-repeatability” where causal attribution would be too strong.

### 1.2 The layers that must not be collapsed

| Layer | Comparison unit | What equality proves | What it does not prove |
| --- | --- | --- | --- |
| L0: declared intent | resolved cell, source, route, treatment, policy, producer/runtime identities | the requested work was nominally the same | identical objects or execution state |
| L1: build | complete imported artifact bytes plus ordered selected logical paths and SHA-256 values | the recorded imported-artifact identity was the same; retained files can additionally prove byte equality | the same Ghidra `Program` model |
| L2: analyzed program | recovered function entry points, body ranges/digests, instructions, symbols, references and flags | Ghidra recovered the same inputs to FID | identical FID database ingest or matching |
| L3: signature population | `(language, full_hash, specific_hash, specific_hash_additional_size, code_unit_size)` as a set and multiset | the current exported signature coverage is the same | names, duplicate provenance, parent/child relationships, flags, scores or decisions |
| L4: logical native FID semantics | signature records plus names, flags, duplicate resolution and complete relationship graph | the database has the same matching-relevant logical contents | byte-identical serialization |
| L5: storage container | `.fidb`/`.fidbf` SHA-256 | equality proves identical serialized bytes | inequality alone does not prove semantic or operational inequality |
| L6: detector outcome | candidates, scores, accepted owner/name, ambiguity/abstention on frozen queries | the measured consumer behavior is the same | adequate recall or precision outside the measured query population |
| L7: truth quality | recovered/hashable truth coverage, TP, FP, FN, precision and recall | the result meets a declared task-specific quality bar | universal ecological performance |

The current JSONL signature ledger fully supports L3 and also retains `name` and
`domain_path` for row-level diagnosis. It does not support L4: the repository explicitly
records native projection as
[`blocked-missing-relationships`](../architecture/lane-databases.md). Parent and
child relations affect native FID scoring, so tuple equality is not proof of
identical matching behavior.

## 2. What Ghidra documents and implements

The public source baseline for this review is
[Ghidra 12.1.3](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.1.3_build),
released 18 August 2026. The retained production evidence predominantly records
Ghidra 12.1.2 DEV,
so the source inspection is one patch release newer and is mechanistic context,
not proof of the exact measured binary's implementation. The official
[Ghidra Function ID documentation](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/doc/fid.xml)
describes two 64-bit hashes over the instructions in a function body, traversed in
address order. The full hash omits the specific values of constant operands while
retaining the mnemonic, some addressing-mode information, and register operands.
The specific hash may retain operands classified as constants rather than
addresses. The documentation also establishes several important boundaries:

- FID is intended for compiled forms that remain sufficiently stable; larger
  compilation changes normally prevent exact matches.
- databases are processor/language specific and can be compiler- or
  source-language specific;
- source programs must be analyzed sufficiently to recover function bodies and
  usable non-default symbols;
- parent and child matches contribute to scoring and disambiguation;
- small functions may match unrelated functions by chance, which is collision or
  ambiguity risk rather than run-time randomness; and
- analysis used to produce libraries should prevent name contamination from FID,
  Library Identification, and inappropriate demangling.

Source inspection is consistent with deterministic primitive hashing when the
analyzed program, Ghidra/language/SLEIGH build, and dynamically loaded
processor-specific instruction skippers are fixed. Ghidra's
[`FidService`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/service/FidService.java)
creates fixed FNV-1a digests, while
[`MessageDigestFidHasher`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/hash/MessageDigestFidHasher.java)
uses fixed masking and placeholder rules. No random source is evident. The more
important upstream dependency is that
[`FunctionBodyFunctionExtentGenerator`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/hash/FunctionBodyFunctionExtentGenerator.java)
hashes the recovered `Function.getBody()`; its own source warns that the recovered
body can be wrong. The primitive can be deterministic while its analyzed input
changes.

The official
[`FunctionIDHeadlessPrescript`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/ghidra_scripts/FunctionIDHeadlessPrescript.java)
also explains why load layout and scalar-reference analysis can alter
address-versus-constant classification and therefore the specific hash. Database
creation is not presented as a canonical serialization protocol: the
[developer guide](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/DevGuide.md#building-fid-databases)
calls out substantial fine-tuning, and the shipped
[production notes](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/data/building_fid.txt)
include manual preparation, common-symbol handling, deduplication, and repacking.
No official bit-for-bit reproducibility guarantee for `.fidb` or `.fidbf` was
found.

There are implementation-level ordering risks worth testing, but they are not yet
demonstrated causes. Ghidra's
[`IngestTask`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/plugin/IngestTask.java)
does not visibly canonicalize every input traversal.
[`FidServiceLibraryIngest`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/service/FidServiceLibraryIngest.java)
iterates the supplied programs, stages functions in a Java `HashMap`, then iterates
its entries; the Java 21 [`HashMap` contract](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/HashMap.html)
does not guarantee order. It admits the first row with a new compound 64-bit
uniqueness hash, while path, offset, and termination state are stored but not all
participate in that hash. This could affect record order, IDs, duplicate
representatives, provenance, or omitted metadata; it has not been shown to cause
the observed SH4, Expat, or paired-audit tuple changes.

### 2.1 Current producer controls

The project already controls many common sources of build drift:

- a deliberately small environment, fixed locale/timezone, `SOURCE_DATE_EPOCH`
  and deterministic archive settings in
  [`pipeline.py`](../../src/fidb_poc/pipeline.py);
- sorted archive-object selection and numbered staging names;
- one isolated PyGhidra process with isolated home/XDG state;
- a reviewed FID-safe analyzer policy in
  [`ghidra_fid.py`](../../src/fidb_poc/ghidra_fid.py);
- sequential object import and analysis; and
- a canonically sorted JSONL signature export.

The exporter itself correctly says that a packed FIDB hash identifies its
container, not its matching coverage. It currently collects project programs into
a Java `ArrayList` without an explicit sort immediately before
`createNewLibraryFromPrograms`; this should be included in the ingest-order
experiment, not assumed to be the cause.

Current seals still omit fields needed for a strong causal repeat claim, including
the producer commit/package digest, full Ghidra installation or JAR digest, Java
binary/vendor digest, worker identity, actual power/voltage state, JVM lifecycle,
instantaneous host load, and some concurrency state.

### 2.2 Project documentation and evidence gaps

The project documentation is not yet internally consistent enough to act as the
repeatability specification.

- [`pipeline.md`](../architecture/pipeline.md) still describes the older
  `analyzeHeadless`/prescript/TSV production path in its detailed Ghidra section,
  while current production uses the in-process PyGhidra implementation above. Its
  manifest inventory also omits the current signature-ledger fields.
- [`sensitivity/factors.toml`](../../sensitivity/factors.toml) records 100%
  comparable-hash retention for the earlier repeat-build and repeat-analysis
  controls. That statement is valid for those measured conditional comparisons,
  but needs an explicit scope note and a cross-reference to the later SH4, Expat,
  and paired-audit evidence so it cannot be read as a production-wide guarantee.
- Final cell seals bind `.fidb` and `.fidbf` directly, while the JSONL ledger is
  bound indirectly through the pipeline-manifest digest. Some direct production
  paths do not emit a ledger at all, as
  [`lane-databases.md`](../architecture/lane-databases.md) acknowledges. A current
  repeatability gate therefore cannot cover every cell at L3.
- Current validation checks identities, count reconciliation, nonempty outputs,
  and ledger integrity, but does not compare a completed cell with a reviewed
  prior L3/L4/L6 yardstick.
- The existing replay comparator usefully separates object, packed-container, and
  ledger identities, but its semantic comparison still bundles ledger and count
  fields. The proposed comparator should expose each layer separately.

The stale C10 comparison-authority digest found during this review is recorded in
section 4.3. These are documentation/evidence-model findings; this study does not
silently rewrite the affected authorities.

## 3. What others have written

No public controlled study was found that repeatedly generates the same Ghidra FID
database from identical objects while varying only JVM, ingest order, filesystem
enumeration, or analyzer concurrency. The available work supports the mechanisms
and the experimental design rather than providing a ready-made stability rate.

- Joren Vrancken's [Computing Ghidra Function ID Hashes](https://blog.nietaanraken.nl/posts/ghidra-function-id/)
  independently reconstructs and checks the FNV-1a calculation. It also shows that
  hashes depend on SLEIGH masks and Ghidra register-space offsets.
- Henry Markarian's senior thesis
  [Function Identification Threats in Embedded Systems](https://www.ideals.illinois.edu/items/131916),
  issued 1 May 2023, builds FID databases for 30 zlib compilations and studies
  discrimination across compiler settings. It is not peer-reviewed and is a
  sensitivity study, not an identical-run repeat study.
- User-filed Ghidra [issue 1532](https://github.com/NationalSecurityAgency/ghidra/issues/1532),
  opened 12 February 2020 with reproducible artifacts, reports a Ghidra-version
  change in recovered ARM function starts against DWARF ground truth. It is useful
  evidence that analysis-version changes can alter the function set supplied to
  FID, not an official Ghidra experimental finding.
- Community Ghidra [issue 2045](https://github.com/NationalSecurityAgency/ghidra/issues/2045),
  opened 27 June 2020, and
  [discussion 7515](https://github.com/NationalSecurityAgency/ghidra/discussions/7515)
  describe exact-hash sensitivity to compiler and optimization differences. They
  are field reports, not controlled evidence of stochastic hashing.
- The BAR 2025 paper
  [Ghidra: Is Newer Always Better?](https://doi.org/10.14722/bar.2025.23003),
  published 28 February 2025, compares 30 Ghidra versions on malware and finds
  version-dependent downstream analysis and code-similarity differences. It does
  not study FID production repeatability.
- Andriesse et al.,
  [An In-Depth Analysis of Disassembly on Full-Scale x86/x64 Binaries](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/andriesse),
  show that function recovery is materially less reliable than instruction
  recovery across binary-analysis tools. This matters because FID hashes the body
  Ghidra recovered, not an independent source-level oracle body.
- Lamb and Zacchiroli's
  [Reproducible Builds](https://doi.org/10.1109/MS.2021.3073045) and LLVM's
  [deterministic-build guidance](https://blog.llvm.org/2019/11/deterministic-builds-with-clang-and-lld.html)
  identify time, path, filesystem order, hash-table iteration, random seeds, and
  parallel completion order as separate variables. That decomposition should be
  carried into the FID experiment rather than labeling every changed artifact
  “random.”
- Kim et al.,
  [Revisiting Binary Code Similarity Analysis](https://doi.org/10.1109/TSE.2022.3187689),
  cross compiler family/version, optimization, architecture, PIE, LTO, and
  analysis correctness; their public [BinKit matrix](https://github.com/SoftSec-KAIST/binkit)
  is a useful methodological precedent. This is binary-similarity research, not a
  FID repeatability result.

## 4. Existing internal studies: what they do and do not answer

### 4.1 FID hash sensitivity and function recovery

The user's public
[`FIDB_Sensitivity`](https://github.com/SegmondFault/FIDB_Sensitivity)
study is the main prior factor study. Its compact local evidence capsule is retained
at `/home/grayadmin/Projects/fidb/FIDB_Sensitivity_Study`. It covers six libraries,
three routes, 38 controlled comparisons, and 407,066 compressed function-pair rows.
Its deleted 18.72 GiB raw workspace is represented by a retained evidence-packet
digest; the compact release can recompute the reported counts but is not a full raw
rerun on arbitrary hosts.

The result is not “FID is stable.” It is more useful:

- re-analysis and identical-build controls retained 100% of full and specific
  hashes **among functions hashable in both arms** on the three measured routes;
- only 3,990/5,642 (70.72%) tracked macOS/ARM64 opportunities and
  18,810/21,858 (86.06%) Windows/x86-64 opportunities were hashable in both
  repeat arms; ARM32 was 32,064/32,072 (99.98%);
- the macOS/ARM64 baseline recovered 86.71% of verified functions and produced a
  usable FID hash for 70.72%; the Windows baseline recovered 92.32% and hashed
  86.06%;
- an ARM32 recovery-policy comparison moved verified discovery from 59.84% to
  94.89%, while also adding 114 possible unverified functions; and
- intended factor changes were often large: ARM32 GCC-to-Clang retained 0% of
  comparable full hashes, O2-to-O0 retained 0.90% on ARM32 and 0.11% on Windows,
  and the macOS frame-pointer comparison retained 31.68%.

Those findings define factors to pin or stratify. They also demonstrate why a
conditional 100% retention number must always be accompanied by its truth-coverage
denominator.

### 4.2 OpenSSH longitudinal churn

The retained pilot at
`/home/grayadmin/Projects/fidb/usage-tradeoff/experiments/fid_version_longitudinal_openssh`
holds one macOS/ARM64 Apple-Clang/O2 route fixed across seven OpenSSH releases.
Adjacent-release full-hash retention ranges from 59.62% to 91.79%; 7,022 hashable
observations collapse to 2,061 unique full hashes. This measures deliberate source
version drift and potential database compaction, not repeated-production
non-repeatability or detector recall.

### 4.3 Reference form and downstream recall

The controlled C10 comparison holds 444 post-link query composites, truth,
scoring, and thresholds fixed while changing only the reference form. The rates
below come from the tracked
[`c10-reference-form-comparison-v1.json`](../../validation/evidence/c10-reference-form-comparison-v1.json)
receipt; the human-readable
[`C10 reference-form finding`](../../validation/C10_REFERENCE_FORM_FINDING.md)
currently contains a stale pre-rebind comparison-authority digest and should be
corrected separately.

| Reference form | Recall | Precision |
| --- | ---: | ---: |
| Pre-link archive members | 66.8553% | 96.7805% |
| Post-link whole-archive images | 91.4634% | 99.0392% |
| Archive plus linked | 91.5743% | 99.0381% |

This covers 4,502,211 labelled positive-owner decisions and 40,519,899 eligible
wrong-owner decisions. Another 167,240 truth opportunities were unresolved and
excluded from the confusion matrix, giving 96.4184% truth coverage. The measured
91.4634% linked recall is therefore conditional on labelled truth. It is a strong
result for a frozen synthetic post-link harness, not end-to-end producer recovery
or an ecological-recall claim. The 24.608 percentage-point recall gain is a
deterministic reference/query construct effect, not production non-repeatability.

A preliminary OpenSSL name-joined bellwether in `dev_notes.md` found 99.8176%
full-hash and 98.9887% dual-hash survival across archive and linked forms, suggesting
that relationship and decision context may explain more of the C10 gap than raw
hash mutation. It is explicitly non-formal: object identity and linker-map-qualified
pairing were not established.

### 4.4 FID-gated ensemble POC

The retrospective report at
`/home/grayadmin/Projects/circl/FIDB_factory/reports/evidence/FID_Gated_Stacked_Ensemble_Study.html`
contains 43,640 Ghidra observations across 52 binaries. Deterministic beta gates
reported 59.67% recall with 100% observed precision; the combined cascade reported
93.43% recall and 99.92% precision. It is useful evidence that context can recover
many misses, but the report explicitly has no operational authority and covers one
macOS/ARM64 route.

## 5. Retrospective audit of current results

### 5.1 Strongest paired evidence: 1,692 reviewed cells

Retained local evidence contains two complete executions of the same reviewed
C80 ranks 31–40 queue. The queue TOMLs differ only in comments, queue name, and
notification outbox. All 1,692 jobs pair by job ID and have the same resolved-cell
SHA-256, pins, and declared Ghidra, Java, and PyGhidra runtime identity.

The exact roots are:

- stock intent: `artifacts/stock-replays/c80-031-040-stock-2026-09-28/stock-replay-queue.toml`;
- stock artifacts: `artifacts/stock-replays/c80-031-040-stock-2026-09-28/artifacts/runs-stock-voltage-2026-09-30/`;
- undervolt intent: `artifacts/stock-replays/c80-031-040-stock-2026-09-28/undervolt-replay-queue.toml`; and
- undervolt artifacts: `artifacts/stock-replays/c80-031-040-stock-2026-09-28/artifacts/runs/`.

These directories are retained local audit evidence and are intentionally not
source deliverables.

#### Integrity checks

For all 3,384 final attempts, an independent read-only recomputation matched the
pipeline-manifest SHA-256 in the cell seal and the signature-ledger SHA-256 in the
manifest. Parsed record, unique-full-hash, and tuple counts also matched the
manifest. Both supported coordinator status checks report 1,692 complete cells and
no running or active failed work. The stock coordinator ledger additionally matches
the digest bound in its audit-compaction plan. No equivalent independently bound
coordinator-ledger digest was found for the undervolt ledger, although its artifact
hash chains are internally self-consistent.

#### Paired outcomes

| Comparison | Exact pairs | Different pairs |
| --- | ---: | ---: |
| Resolved cell and declared runtime identity | 1,692 (100%) | 0 |
| Static archive SHA-256 | 384 (22.70%) | 1,308 |
| Ordered logical object paths and recorded SHA-256 values | 1,122 (66.31%) | 570 |
| `attempted`/`added`/`excluded` counts | 1,651 (97.58%) | 41 |
| Complete seven-field JSONL ledger | 1,551 (91.67%) | 141 |
| Canonical five-field tuple set | 1,609 (95.09%) | 83 |
| Canonical five-field tuple multiset | 1,608 (95.04%) | 84 |
| Packed `.fidb` SHA-256 | 0 | 1,692 (100%) |
| Raw `.fidbf` SHA-256 | 0 | 1,692 (100%) |

The full-row, tuple-set, and tuple-multiset comparisons answer different questions.
Of 58 Poppler pairs with equal five-field sets but different complete ledgers, 57
also had equal tuple multisets but changed `name` values, including absolute random
staging paths embedded in C++ lambda names. The remaining MIPS32-LE/GCC13/Os pair
kept the same set but changed one tuple's multiplicity (4,783 versus 4,782 ledger
rows). Names can affect returned attribution, and relationships/flags are absent,
so none of these 58 differences is proven harmless at L4 or L6.

#### Incidence and extent

- Across all 1,692 pairs, 83 cells (4.91%) had five-field tuple-set drift and 84
  (4.96%) had tuple-multiset drift. The macro mean set Jaccard was 99.9274%, the
  median was 100%, and the micro-Jaccard over all tuple sets was 99.8174%.
- Among 1,122 pairs with equal recorded object identity, 28 cells (2.50%) had set
  drift. The additional multiset-only Poppler pair was in the object-different
  stratum. Across the whole same-recorded-object subset, micro-Jaccard was
  99.9886%. Among only the 28 set mismatches, the median Jaccard was 99.811%, the
  minimum was 97.196%, and the maximum symmetric difference was six tuples.
- Among 570 object-different pairs, 55 cells (9.65%) drifted and aggregate
  micro-Jaccard was 99.6943%.
- Same-recorded-object set drift occurred in Qtbase (11 cells), libiconv (7),
  libjpeg-turbo (5), Brotli (4), and libX11 (1).
- The worst overall pair was Poppler Linux x86-64 with frame pointers omitted:
  92.281% Jaccard and a 243-tuple symmetric difference.

Here, micro-Jaccard is the sum of pairwise intersection sizes divided by the sum
of pairwise union sizes; macro Jaccard gives every cell equal weight.

This is why both cell incidence and population magnitude must be reported. “Only
0.0114% aggregate tuple-set disagreement in the same-recorded-object subset” would
hide the fact that 28 separate cells changed. “2.50% of cells changed” would hide
the fact that most changes were very small.

Counts are not a safe proxy. Forty-five pairs had identical population counts but
different tuple sets; three pairs had different counts but identical tuple sets.
Across more than 9.136 million attempted and 4.234 million added observations, the
two campaigns' aggregate totals differed by only 55 attempted and 45 added records.
`attempted = added + excluded` is FID population accounting, not truth-qualified
recovery or detector recall.

#### Limits and confounds

The stock work-object tree has been compacted. The audit verified its seal-bound
hash lists and the retained undervolt objects, but cannot now independently rehash
both physical object populations. “Same object” in these aggregate results means
the same ordered logical paths and recorded SHA-256 values, not a fresh bytewise
comparison of both trees.

This is the largest and best-paired retained comparison, but not a clean estimate
of a universal nondeterminism rate.

- The evidence labels the runs as stock versus undervolt and as non-corpus audit
  evidence. Actual voltage/setpoint was not sealed, so the observed differences
  cannot be causally attributed to voltage.
- Producer commit, worker identity, JVM lifecycle, and instantaneous host state
  were not sealed.
- Thirty-two stock finals were retries, while every undervolt final was attempt 1.
  Tuple drift occurred in 14/32 retry-affected pairs versus 69/1,660 other pairs.
  Retry history is therefore a material confound, not a voltage effect.
- The cells are heterogeneous by library, route, and treatment. Treating 1,692 as
  identically distributed Bernoulli trials would be false precision.

The defensible conclusion is: **the two named executions are not fully repeatable,
and equal seal-bound selected-object identities were not sufficient to guarantee
an identical exported tuple population.** The data do not identify the causal
factor or the production-wide incidence.

### 5.2 Exact repeats in the main artifact tree

A scan of 10,027 parseable sealed attempt records found fourteen exact
`resolved_cell_sha256` repeat pairs:

- seven same-job retry pairs, all exact at the five-field tuple layer;
- seven cross-job repeat pairs, six exact at the tuple layer; and
- zero byte-identical `.fidb` or `.fidbf` pairs across all fourteen.

These fourteen pairs are not fourteen independent cells: half are retries of the
same job. The one tuple mismatch was cross-job Expat x86-64/GCC/O2. Its ordered
eight retained objects were independently byte-compared and its counts were
identical (`342 attempted / 307 added / 35 excluded`), but the two 284-tuple sets
had intersection 282 and union 286, for 98.6014% Jaccard. `normal_scanPi` and
`big2_ignoreSectionTok` were affected.

A third configuration-equivalent Expat run with the same recorded object identities
and counts but a different resolved-cell digest makes the three-run
intersection/union 258/312 (82.6923%). That is a useful reproduction target, not a
measured incidence: the broader key cannot bind producer revision or all execution
state.

An exploratory grouping of 519 seals into 256 broader configuration-equivalent
groups found 242/256 exact tuple populations and 249/256 exact count triples.
Among 235 groups with exact ordered object lists, ten had tuple drift. These groups
are diagnostics only because the retained seals lack enough identity to prove an
identical producer. All 519 manifest and ledger hash chains were independently
recomputed successfully.

### 5.3 OpenSSL SH4: a known unstable sentinel

The tracked
[`pipeline reproducibility evidence`](../../benchmarks/pipeline-reproducibility-reference-host-2026-09-03.toml)
records five OpenSSL 3.5.8 SH4/GCC13/O2 runs with the same recorded identities for
1,107 selected objects and five distinct canonical ledger digests at outer worker
counts 1, 10, 20, and 29. Direct five-field comparison gives intersection 9,522 and union 9,535
(99.8637% Jaccard). Lowering outer concurrency to one did not restore stability;
that does not establish which internal analyzer, scheduling, JVM, or host factor
caused the drift.

Two later 127-GiB runs produced further distinct ledgers while a four-core Ghidra
limit was active. Across retained runs, affected names include `DES_ede3_cfb_encrypt`,
`DES_ofb_encrypt`, `SSL_CIPHER_description`, `ossl_statem_server_read_transition`,
and several `caseD_*` functions. Producer revision and relevant execution state
were not fully sealed, so this does not isolate the cap's effect; there has not
been a randomized core-limit ablation.

### 5.4 Negative and separating controls

Several controls show why the layers must remain separate.

- A 54-cell zlib replay recorded in
  [`c-route-toolchain-canary`](../../coverage/evidence/c-route-toolchain-canary-v1-reference-host-2026-09-02.toml)
  had 48/54 identical object populations, 53/54 equal FID comparison results, and
  0/54 byte-identical packed FIDBs. The single SH4 count mismatch predates the
  present tuple-ledger evidence, so it should not be upgraded into a tuple-drift
  claim.
- Three Windows LLVM-MinGW OpenSSL builds changed 1,100/1,139 object hashes while
  preserving an identical canonical signature ledger. Object-byte inequality does
  not imply FID-population inequality.
- Staged-backend experiments preserved canonical FID evidence while packed
  containers changed. Packed-byte inequality does not imply matching inequality.
- A 4-GiB versus ergonomic-heap comparison preserved the canonical digest, and ten
  previously compared routes preserved both objects and signatures. Heap remains a
  factor to test, but is not already demonstrated as causal.

## 6. What is established, and what remains unknown

| Claim | Status |
| --- | --- |
| Raw `.fidb` bytes differed in all retained paired sets examined | Established for the 1,692-pair, fourteen-pair, and 54-cell audits |
| Raw `.fidbf` bytes differed in the audits where both forms were compared | Established for the 1,692-pair and fourteen-pair audits |
| Raw container equality is the right semantic gate | Rejected by implementation and retained controls |
| Counts are sufficient to detect signature drift | Rejected; 45 large-audit pairs had equal counts and different tuples |
| Fixed selected objects guarantee an identical tuple population | Rejected by 28 same-object pairs, Expat, and SH4 |
| The primitive hash algorithm itself uses randomness | No evidence; 12.1.3 source supports deterministic hashing when the analyzed `Program`, Ghidra/language/SLEIGH code, and loaded instruction skippers are fixed |
| The drift occurs downstream of the recorded selected-object identity | Strongly localized for the sealed-identity and retained-byte cases, but the exact analyzer/state cause is unproven |
| Program/ingest order explains the drift | Plausible source-level risk, untested |
| Voltage caused the 1,692-pair differences | Not established; actual setting and confounds are unsealed |
| Current tuple equality proves native FID decision equality | False; relationships and relevant flags are absent |
| The observed tuple drift is operationally negligible | Unknown until frozen native queries are run against each replicate |
| Production-wide incidence is 2.50% or 4.91% | Not established; those are descriptive rates for one heterogeneous paired audit |
| A reproducible database necessarily has good recall | False; prior truth-qualified and C10 results show otherwise |

## 7. Prospective experiment programme

The experiment should proceed from the cheapest, most isolated boundary to the
most expensive end-to-end boundary. Running only repeated full builds would mix
build drift, Ghidra recovery, ingest, serialization, and matching into one result.

### 7.1 Prerequisite instrumentation

Before spending another large campaign, create a versioned, read-only comparator
and a relationship-complete export. Each attempt should bind and export:

1. producer Git commit and dirty-state/package or container digest;
2. Ghidra installation/JAR tree digest, application properties, PyGhidra version,
   Java binary digest/vendor/version and SLEIGH/language digest;
3. worker, JVM, heap, `ActiveProcessorCount`, analyzer pool, CPU affinity, host
   identity, actual power/voltage setting, temperature/load summary and whether the
   JVM/project was fresh or reused;
4. ordered object paths and bytes, archive members/order, executable-section
   digests, staging paths and import order;
5. per-program functions with entry point, symbol, body ranges, a canonical body
   digest, instruction count, termination flag, recovered references and analysis
   warnings;
6. full/specific hashes, additional-specific size, code-unit size, duplicate
   resolution, auto-pass/fail/force-specific/force-relation flags and every
   parent/child relation used by native scoring;
7. packed container digests as diagnostic storage identities; and
8. for a frozen query set, every candidate, component score, accepted
   name/library owner, ambiguity/abstention, TP/FP/FN label and reason code.

Emit separate canonical digests for L2 program recovery, L3 tuple set and
multiset, L4 relationship-complete logical database, L5 container, and L6 decision
ledger. Do not overload one field named `semantic_digest`.

The comparator should verify seal -> manifest -> ledger/export hashes before
comparison, emit a sealed JSON receipt, and retain both incidence and extent. The
current retrospective audit should then be rerun through that supported tool so its
numbers are reproducible rather than only analyst-recomputed.

### 7.2 Sentinel panel

| Sentinel | Why it is in the panel |
| --- | --- |
| OpenSSL SH4/GCC13/O2 | repeatedly unstable with fixed 1,107-object input; best known positive control |
| Expat x86-64/GCC/O2 | exact resolved-cell and object repeat with a 98.60% two-run tuple Jaccard |
| Qtbase, libiconv, libjpeg-turbo, Brotli and libX11 cases from the paired audit | same-object drift on current high-rank corpus material |
| Poppler x86-64/frame-pointer-omitted | largest end-to-end tuple difference; build drift must be separated first |
| Windows LLVM-MinGW OpenSSL | object-byte instability with stable tuple population; separating control |
| A stable ELF zlib route | negative repeatability control and regression alarm |
| C10 linked/archive frozen queries | existing relationship-sensitive detector/recall yardstick |

Preserve the exact historical objects for the first five categories. Rebuilding
the source before the analysis-repeat phase would destroy the isolation the panel
is intended to provide.

### 7.3 Experiments

#### E0 — comparator and evidence-schema qualification

Run the new comparator over retained attempts only. It must reproduce every
reported hash chain, count matrix, tuple incidence, Jaccard, and named outlier.
Hand-audit a sample of changed and unchanged cells. This phase costs no new Ghidra
production and is a gate for all later phases.

#### E1 — frozen analyzed-program hashing

Copy a sealed analyzed Ghidra project or equivalent immutable `Program` fixture,
and pin the exact Ghidra/language/SLEIGH build and loaded instruction skippers.
Export hashes repeatedly:

- repeatedly in one JVM;
- from fresh JVMs;
- with programs enumerated in fixed, reversed, and seeded-random order.

Use at least 100 cheap repetitions per selected fixture. Exact L2 inputs under the
same pinned implementation should produce exact L3 tuples. Any difference
localizes a bug to export/hashing or the claim that the complete input was frozen;
it should stop the programme before full builds.

#### E2 — frozen-program database ingest

Create fresh databases repeatedly from the same frozen programs. Cross:

- fixed, reversed, and seeded-random program order;
- fixed and permuted folder/enumeration order; and
- duplicate-equivalent functions with deliberately different provenance or
  termination metadata.

Compare L3 tuples, L4 relationships/flags/duplicate representatives, L5 bytes,
and L6 frozen-query results. A raw-file difference with exact L4 and L6 is storage
non-repeatability. An order-dependent L4 or L6 result is a producer defect even if
tuple sets remain equal.

#### E3 — fixed-object reanalysis

For each sentinel, import the exact same ordered objects into fresh projects and
rerun analysis/FID creation. First run an unfactored production baseline with fresh
JVMs (E3a) and pass those replicates immediately through E5. Only after the L6
capture and impact comparison work should E3b screen possible causes with a
randomized blocked design rather than changing everything at once:

- Ghidra active processor count 1 versus 4;
- fresh versus intentionally reused JVM/project state;
- isolated single route versus representative outer-worker load;
- canonical versus reversed/seeded object import order; and
- controlled stock versus undervolt only if the actual setting is measured and
  sealed for every attempt.

Block by exact library/route/treatment/object population and randomize execution
order within a block. Insert baseline repeats throughout the run so time and host
warm-up cannot masquerade as factor effects. A fractional factorial screen may be
used after baseline incidence is measured, followed by a one-factor confirmation
for any apparent cause.

Thirty runs per arm can expose gross instability and estimate common effects, but
is not enough to certify a low event rate. If the true cell event probability were
2.5%, 119 independent repeats would be needed for a 95% chance of seeing at least
one event. Because functions within a binary and cells within a library are
clustered, the route/library cell—not the function row—is the primary experimental
unit.

#### E4 — clean-build repeatability

Only after E3 localizes analysis behavior, rebuild source into fresh directories.
Hold the toolchain binary and flags fixed, then separately vary:

- absolute build/staging path;
- time and inherited environment;
- build parallelism and archive member order;
- compiler random seed where supported, such as GCC's
  [`-frandom-seed`](https://gcc.gnu.org/onlinedocs/gcc-15.2.0/gcc/Developer-Options.html);
- deterministic versus deliberately perturbed archive metadata/order, informed by
  GNU `ar` [deterministic mode](https://www.sourceware.org/binutils/docs/binutils.html); and
- clean versus cached build state.

Compare archive metadata, selected object bytes, executable sections, and all later
layers. PE/COFF and Poppler are priority cases; the stable Windows LLVM-MinGW tuple
control prevents byte drift from being mislabeled as semantic failure.

#### E5 — downstream FID decisions and recall

Run the same relationship-complete native query suite against every E2--E4
replicate, beginning with E3a before launching E3b's factor screen. Freeze query
programs, active database selection, thresholds, scoring, truth, and
winner-selection policy. Report:

- candidate-set and score changes;
- accepted name and library-owner flips;
- match, ambiguity, and abstention flips;
- paired TP, FP, FN and TN counts;
- producer truth recovery/hashability; and
- detector precision, recall, FPR and F1 with paired deltas.

This is the experiment that decides whether a small tuple difference is negligible
for the intended use. Exact-tuple survival alone bypasses relationships, scoring,
thresholds, and winner selection.

#### E6 — version qualification

Repeat the qualified sentinel panel whenever Ghidra, Java, PyGhidra, a language or
compiler specification, analyzer policy, producer implementation, or important
toolchain version changes. An upgrade is a sensitivity comparison and should not be
pooled into the same-condition repeat rate.

### 7.4 Analysis contract

Pre-register these outputs before execution:

- **incidence:** fraction of cells with any L2, L3, L4, or L6 difference;
- **extent:** symmetric difference, set and multiset Jaccard, plus changed rows per
  cell;
- **hotspots:** library, route, treatment, function, body size, call degree,
  analyzer warning and retry history;
- **operational effect:** decision-flip rate, wrong-owner flips, recall and
  precision deltas, and score-margin changes; and
- **cost:** stage wall time, CPU time, peak RSS, retries and failures.

Report macro distributions and micro aggregates together. Use paired intervals or
paired bootstrap/resampling at the binary or cell level; do not treat millions of
function rows as independent observations. Keep failed/retried attempts as a
predeclared stratum rather than silently replacing them with finals.

If no events are observed, state what the repeat count can exclude. With independent
trials, the exact one-sided 95% upper bound after zero events is
`1 - 0.05^(1/n)`:

| Zero-event repetitions | 95% upper bound on event probability |
| ---: | ---: |
| 2 | 77.64% |
| 10 | 25.89% |
| 30 | 9.50% |
| 60 | 4.87% |
| 100 | 2.95% |
| 300 | 0.99% |

Two perfect replays are a useful smoke test, not evidence of rare-event stability.

## 8. Proposed production yardstick

Use orthogonal labels instead of a single reproducibility score:

| Label | Requirement |
| --- | --- |
| `declared-input-repeat` | all L0 identities complete and equal |
| `object-repeat` | complete imported artifact bytes equal, or a seal-bound digest equality whose retention limitation is explicit |
| `signature-population-repeat` | exact L3 set and multiset digests |
| `native-semantic-repeat` | exact relationship-complete L4 digest |
| `decision-repeat` | exact frozen L6 candidate/score/decision ledger |
| `quality-qualified` | independent L7 coverage, precision and recall gates pass |
| `container-repeat` | exact L5 bytes; recorded separately and normally informational |

### 8.1 Interpretation classes

- **Storage-only drift:** L5 differs while L4 and L6 are exact. No matching impact
  is expected under that declared L4 contract and none was observed on the frozen
  L6 query set. This remains relevant to binary reproducibility, caching, signing,
  and provenance, and should not be generalized beyond the measured consumer
  population. Do not call it byte reproducible.
- **Signature or relationship drift without observed decision drift:** the build is
  not semantically reproducible. It may be classified as operationally equivalent
  only for the tested query population, with an explicit finite-sample bound. It is
  not automatically negligible.
- **Decision drift:** any accepted-owner/name, ambiguity, threshold, TP/FP/FN, or
  score-margin change is material and requires cause and risk assessment.
- **Stable but low quality:** exact L3--L6 repeats with poor L7 recall or precision
  fail quality qualification. Deterministic failure is still failure.

### 8.2 Initial gates to validate, not silently canonize

The first controlled campaign should validate or revise these proposed gates:

1. **Identity gate:** an attempt with incomplete producer/runtime/host identity is
   “uninterpretable,” not a passing repeat.
2. **Gold repeat target:** L3 and L4 must be exact for fixed-object controls. Any
   drift rejects fixed-object end-to-end semantic repeatability for that tested
   stratum and opens an investigation, even when its magnitude is small. It does
   not by itself refute deterministic primitive hashing of a fully fixed input.
3. **Safety gate:** no newly confident wrong-library/application owner or other
   high-confidence false positive on labelled frozen queries.
4. **Non-inferiority gate:** the one-sided 95% lower confidence bound for producer
   truth coverage and detector recall delta must remain above -0.25 percentage
   points, or another prospectively declared task-specific margin.
5. **Absolute quality floor:** each route/query class must set a truth-based recall
   and precision floor. For the existing C10 linked synthetic harness, preserving
   at least 90% recall and no more than a 0.25-point regression is a reasonable
   initial qualification rule because the sealed baseline is 91.4634%. It is not a
   universal or ecological FID threshold.
6. **Micro-change label:** tuple churn below 0.1% of the union may be described as
   “micro” only at L3. It becomes “negligible” only after L4 and L6 pass and the
   finite query coverage is stated.
7. **No proxy gates:** raw container hashes and count triples remain diagnostics;
   neither can pass or fail semantic admission alone.

Wrong-owner flips deserve a harder gate than missed matches because a confident
false attribution can mislead an analyst. Abstention and false-negative budgets can
use task-specific non-inferiority margins, but must still be reported as counts and
rates rather than hidden in a composite score.

### 8.3 Qualification cadence

Run the complete sentinel panel before admitting a new Ghidra/JDK/language-policy
or producer revision. During an unchanged production epoch, interleave sealed gold
sentinels and a randomized sample of duplicate cells so that slow host-state drift
is observable. Accumulate evidence by exact route/library stratum; do not pool a
stable x86 route with an unstable SH4 route to manufacture a reassuring average.

When a sentinel changes:

1. quarantine the candidate output without deleting either attempt;
2. identify the first differing layer;
3. rerun the smallest isolating experiment at that boundary;
4. run frozen native queries before calling the change harmless; and
5. admit a new expected digest only through a reviewed authority change, never by
   overwriting the old yardstick.

## 9. Recommended next work

In order:

1. implement and test the relationship-complete export and layered comparator;
2. freeze a machine-readable receipt for the 1,692-pair retrospective audit;
3. run E1 and E2, which are cheap and isolate primitive hashing from ingest;
4. run unfactored fixed-object E3a baselines on OpenSSL SH4, Expat, and the five
   current same-object library sentinels;
5. run the frozen relationship-sensitive query suite against every baseline
   replicate; and
6. only then extend to E3b and screen concurrency, JVM, order, host-load, and
   measured-power factors;
7. use the resulting effect sizes and costs to set the permanent sample cadence.

Until E5 exists, the honest production statement is:

> No retained paired `.fidb` comparison examined was byte-identical, and a small
> but real amount of signature-population drift has been observed after recorded
> selected-object identity was held fixed. Its downstream recall and attribution
> impact is not yet measured. Counts and current signature tuples are necessary
> but insufficient yardsticks.

## 10. Evidence and search limits

Primary local sources include:

- [`pipeline-reproducibility-reference-host-2026-09-03.toml`](../../benchmarks/pipeline-reproducibility-reference-host-2026-09-03.toml)
- [`ghidra-concurrency-reference-host-127g-2026-09-09.toml`](../../benchmarks/ghidra-concurrency-reference-host-127g-2026-09-09.toml)
- [`c-route-toolchain-canary-v1-reference-host-2026-09-02.toml`](../../coverage/evidence/c-route-toolchain-canary-v1-reference-host-2026-09-02.toml)
- [`staged-backends-reference-host-2026-09-03.toml`](../../benchmarks/staged-backends-reference-host-2026-09-03.toml)
- [`C10_REFERENCE_FORM_FINDING.md`](../../validation/C10_REFERENCE_FORM_FINDING.md)
- [`lane-databases.md`](../architecture/lane-databases.md)
- [`ghidra_fid.py`](../../src/fidb_poc/ghidra_fid.py)
- [`width_run.py`](../../src/fidb_poc/width_run.py)

The 1,692-pair and main-artifact figures were independently recomputed from
retained local seals, manifests, and JSONL ledgers. A tested layered ledger
comparator and a compact receipt for the controlled Expat pilot now exist, as
described in the linked follow-up. The 1,692-pair retrospective audit still lacks
its own reviewed compact receipt and supported batch recomputation path, so it is
not yet publication evidence.

The external search covered official Ghidra documentation and source, public Ghidra
issues/discussions, the user's public GitHub study, direct FID writing, Ghidra
analysis-version research, binary-analysis accuracy work, and reproducible-builds
guidance. Absence of a discovered identical-input FID production study is not proof
that none exists.
