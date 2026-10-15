# Measurement contract

## Question

For fixed retained object inputs, does repeated FID production preserve the same
exported signature population? If it does not, is the first observed change in
fresh import/analysis, FID population from an already-analyzed project, or only
database serialization? Does reducing Ghidra's analysis-pool size eliminate the
observed change at acceptable cost?

The project-level interpretation question is separate: given the result, can FID
still be operated as a useful library-attribution signal without claiming
complete recall or deterministic regeneration?

## Comparison layers

The study keeps the following layers separate.

| Layer | Unit | Status in this pilot |
|---|---|---|
| L0 | declared intent and runtime identity | Partly bound |
| L1 | ordered imported objects and SHA-256 values | Bound for Expat |
| L2 | recovered analyzed-program model | Localized indirectly, not exported completely |
| L3 | canonical FID signature set, multiset and full-row ledger | Measured |
| L4 | names, flags, duplicate resolution and complete relationship graph | **Not measured** |
| L5 | serialized `.fidb` and `.fidbf` bytes | Measured diagnostically |
| L6 | native candidates, scores, owner/name decision and abstention | **Not measured** |
| L7 | truth-qualified coverage, precision, recall and false-positive rate | **Not measured** |

The primary L3 tuple is `(language, full_hash, specific_hash,
specific_hash_additional_size, code_unit_size)`. Full seven-field rows add `name`
and `domain_path`. Equality at L3 does not prove equality at L4 or L6 because the
current export omits native FID relationships and some matching-relevant state.

## Fixed fixtures

### Expat object set

The principal fixture is Expat 2.8.4, route `linux-x86-64-gcc`, treatment
`baseline_o2`, language `x86:LE:64:default`, compiler specification `gcc`, and
analysis policy `ghidra-fid-safe-analysis-v1`. The ordered eight-object manifest
has SHA-256
`69363b63056c7040b0f77f5cdce964ca338096e22ba4801d83a5b4bc3da00a73`.
The eight retained objects total 310,560 bytes.
The Expat and isolated `xmltok.o` trials used diagnostic policy
`ghidra-default-diagnostics-v1`.

The diagnostic full-set manifest uses the original **unnumbered** basenames
`random_arc4random.o`, `random_arc4random_buf.o`, `random_dev_urandom.o`,
`random_getentropy.o`, `random_getrandom.o`, `xmlparse.o`, `xmlrole.o`, and
`xmltok.o`. The isolated manifest uses the staging label `0008-xmltok.o`; it is
the same 145,448-byte object with SHA-256
`5d1b926b0a247734d3ccfed1a961593fe403b79a8f76927354a6bda672e9d1cf`,
not a ninth or differently compiled input.

Production normally stages objects with numbered names. The diagnostic therefore
held bytes, order and diagnostic names fixed, but did not replay that production
naming detail. It is a valid within-pilot fixed-input comparison, not an exact
production-path replay.

### MIPS contrast

The negative control is one retained Protobuf 36.1 MIPS32-LE object,
`0085-zero_copy_stream_impl.cc.o`, 64,444 bytes, SHA-256
`ce10e52190688ad6bc599ca99771b0a2cec29da492b6bcf07edada5981899591`.
It was executed by the companion `fid_build_policy_oracle.py`, not the later
Expat object-set oracle. Its older result schema does not capture the same runtime
fields and it did not export raw `.fidbf`. It is a useful stable contrast for the
shared producer path, not a fully symmetric arm or a population-rate estimate.
It used the separate `ghidra-lsda-burst-20-per-minute-v1` diagnostic logging
policy; that logging difference is another reason not to treat it as a symmetric
factor arm.

## Runtime

The measured runtime was Ghidra 12.1.2 DEV (build `2026-Jun-29 1514 GMT`,
properties SHA-256
`6c9c4c2ea57918ad96e14e85d0ecb37fe6ccb4648f972bc62392629dbec8b45d`),
PyGhidra 3.1.0, Java 21.0.11, Linux x86-64, locale `C`, and timezone `UTC`.
Each completed trial used a fresh Python/JVM process and an isolated Ghidra home.

Recorded `wall_time_ns` begins **after JVM startup**. It covers the measured
analysis/population and export region, not process launch or full end-to-end job
latency. Ratios and means in this study must be interpreted within that timing
scope.

## Executed design

1. Repeat a one-object MIPS control ten times in fresh JVMs.
2. Analyze and populate FID from the same ordered eight-object Expat manifest
   eight times in fresh projects and JVMs.
3. Analyze isolated `xmltok.o` three times at the effective default Ghidra pool.
4. Treat the analyzed project from the first full Expat trial as immutable source
   evidence. Deep-copy it for each of ten fresh-JVM population-only trials; never
   open the source in place.
5. Verify an explicit final-launcher `cpu.core.override=1` on a population-only
   trial, then attempt isolated analysis under the same requested override.
6. Analyze isolated `xmltok.o` three times with a verified exact two-thread pool.

The original “limit 4” and “limit 1” full-Expat groups were not valid factor
arms. Ghidra's launcher appended empty core properties after `JAVA_TOOL_OPTIONS`,
so both ran at the default pool. The reported effective pool of 10 is based on a
post-hoc launcher-precedence audit plus a later instrumented execution of the same
path; early result receipts did not record it directly. Those eight runs are
therefore pooled only as default-path baselines.

The one-thread isolated analysis exceeded a 360-second cutoff and did not produce
a complete result receipt. Its timeout is operator-observed exit 124; the failed
attempt's effective property is not independently sealed. Only the separate
population-only trial independently verifies override 1 and pool size 1.
The retained `application.log` corroborates ongoing analysis for approximately
346 seconds (14:38:49–14:44:35 UTC): it has SHA-256
`115763b69ae88281df831ced764dd2f7487116ea357ebd5306fffa7ef24387f7`,
861,044 bytes and 6,230 lines. That log corroborates work before the cutoff; it is
not an atomic timeout receipt or sealed proof that the failed analysis ran with
an effective pool of one.

## Outputs and comparisons

For completed object-set trials the harness retained counts, a canonically sorted
JSONL signature ledger, packed `.fidb`, raw `.fidbf`, input identities and runtime
evidence. Comparisons report separately:

- exact five-field tuple-set equality;
- tuple-set intersection, union and Jaccard;
- tuple-multiset equality;
- exact complete seven-field-row ledger equality;
- attempted, added and excluded counts; and
- `.fidb` and `.fidbf` byte identities.

Container inequality is never promoted into semantic inequality. Count equality
is never promoted into signature equality.

## Statistical interpretation

The independent experimental unit is a fresh build or population trial, not a
function row and not each pairwise comparison. The 28 pairwise comparisons among
eight Expat runs are correlated descriptions of eight trials.

For zero observed events in `n` trials, the report shows the exact one-sided 95%
binomial upper bound `1 - 0.05^(1/n)`. The 25.89% value after zero events in ten
trials assumes independent and identically distributed Bernoulli trials. Fresh
processes improve separation, but sequential trials on one host do not prove the
i.i.d. assumption. The bound is therefore an orientation under that model, not a
certification of a rare event rate.

No inferential claim is made from the three-run concurrency arms. In particular,
the study does not claim that two threads cause more drift than ten threads. It
shows only that a verified two-thread setting did not eliminate drift and was
slower in this fixture.

## Admission and interpretation rule

The pilot result supports a conditional project-level GO only under this
operating contract:

- deploy exact sealed artifacts rather than promising reconstruction;
- interpret matches as evidence and no-match as unknown;
- qualify each route and version against independent truth;
- preserve ambiguity and abstention rather than forcing ownership; and
- require L4, L6 and L7 gates before calling L3 drift operationally negligible.

A perfectly repeatable candidate still fails if its precision or recall is below
the declared absolute floor. Conversely, an L3 difference may turn out not to
change native decisions, but that has not yet been demonstrated here.

The tracked
[C10 comparison receipt](../../../validation/evidence/c10-reference-form-comparison-v1.json)
supplies bounded evidence that this contract can be useful: its linked synthetic
harness measured 91.4634% recall and 99.0392% precision with 96.4184% truth
coverage. Those figures belong to that frozen harness, not this pilot or an
ecological population; they demonstrate useful precision alongside a remaining
coverage and false-negative boundary.

Query-side analysis is a separate repeatability boundary and was not tested here.
An L6 follow-up must first compare all candidate reference FIDBs against identical
frozen query projects, then separately repeat fresh analysis of the same target
binaries. That two-stage design separates reference-generation variability from
target-analysis variability and bounds whether no-match behavior itself moves.

## Provenance limitations

The repository worktree contained unrelated uncommitted changes before the pilot.
The diagnostic harness evolved additively while evidence was collected. The core
FID build path in `src/fidb_poc/ghidra_fid.py` remained at the recorded SHA-256,
but the final diagnostic-script hashes do not identify every early executed
snapshot. The package is bound by retained input/output/runtime identities and
the unchanged producer-path hash, not by a clean commit claim.

The study changed no coordinator state, armed no queue, admitted no database and
deleted no retained evidence.
