# Project nondeterminism report

Status: repository-wide retrospective audit and HPC-readiness decision,
updated 14 November 2026 with the controlled OpenSSL BSim cache-race result and
six-cell production follow-through.

## Bottom line up front

The project has **not** established deterministic regeneration of FID or BSim
semantics from source or object files. It has established something narrower
and still valuable:

- reviewed inputs, routes, plans, runtime identities, evidence aggregation and
  release packaging can be made deterministic;
- a frozen analyzed Ghidra project reproduced one FID signature ledger 10/10;
- fresh Ghidra analysis has produced different FID signature populations from
  identical objects in both OpenSSL/SH4 and Expat/x86-64;
- OpenSSL/MIPS BSim generation was traced to two unsynchronized Ghidra 12.2
  lazy-cache initializers; a two-line synchronization patch made all six
  normal-parallel frozen-project trials converge exactly;
- the subsequent six-cell OpenSSL production run published all three MIPS
  cells, but quarantined all three ARM cells after two attempts; two ARM lanes
  repeated exactly while the third changed one function vector by one feature
  despite repeating the same missing-function set; and
- raw FIDB/FIDBF container bytes are not a semantic identity and have repeatedly
  differed even when the canonical signature population was stable.

The production-safe answer today is therefore **containment, not deterministic
reconstruction**: preserve and reuse the exact admitted artifact and its sealed
attempt; treat every fresh analysis as a new candidate; compare it at the
function/signature layer; and preserve failed and divergent attempts as
experimental evidence.

For HPC, the project is ready to scale deterministic orchestration, but it is
**not ready to assume that multiplying cores merely reproduces the same semantic
database faster**. HPC admission needs a repeatability campaign stratified by
library, route, treatment, Ghidra version and producer (FID or BSim), with exact
per-function evidence retained for every repeat.

### One-page status map

| Boundary | Current status | What that means |
| --- | --- | --- |
| Source, recipe, toolchain and route identity | controlled | Pins, digests and canonical resolution prevent silent input drift. |
| Plan, queue and validation aggregation | controlled | Generated authorities and aggregate reports have deterministic/idempotent paths with regression tests. |
| Build object bytes | route-dependent | Many routes are stable; the observed LLVM-MinGW route was byte-variable across rebuilds while its FID ledger stayed stable. |
| Fresh Ghidra analysis | unresolved | Fixed objects have produced different recovered/signature populations in named FID fixtures. |
| FID population from one frozen analyzed project | stable in one experiment | Ten fresh JVMs emitted the same 307-row ledger; this is not proof for all projects or native relationships. |
| FIDB/FIDBF container bytes | non-repeatable in tested fixtures | Compare canonical semantics and retain exact artifacts; do not use container hashes as semantic equivalence. |
| Fresh BSim signature generation | one bounded defect solved; wider repeatability unresolved | Untreated and core-restricted MIPS trials varied; six patched normal-parallel frozen-project trials converged exactly. In production, three MIPS cells passed, three ARM cells repeated deterministic missing-function failures, and one ARM cell also changed one vector between its two attempts. |
| Backend decision/recall equivalence | insufficiently tested | Equal counts or vectors do not prove equal query outcomes, attribution, precision or recall. |

## Worked example: OpenSSL BSim v35 versus v36

### Problem

OpenSSL qualification v35 passed and v36 failed even though both selected the
same exact source cell:
`openssl@3.5.8:linux-mips32-le-gcc:optimization_o0`.

Both runs used:

- cell seal
  `ee29a6dd4d00e20b5bd6b7f861134b3058bb8f092ca72653f17b900d4f797a22`;
- 1,110 objects, 14,261,692 bytes, with semantic inventory digest
  `7101bc0e9e83231d4d8736931f60212bcd0975baa54d5152066afff1ff5169fb`;
- Ghidra 12.2 PUBLIC and execution-manifest digest
  `b581a28d54a37be54869d890fb0e30bf0c5b1596e565b468c0f366ef2965f0c6`;
- Java 25.0.5+8-LTS with
  `-Xms256m -Xmx4g -XX:ActiveProcessorCount=4`; and
- byte-identical relevant capture, import, normalization and verification
  modules as recorded in each capture result.

The logical Program inventory is also equal: both contain the same 1,110
Programs and the canonicalized `.programs` population hashes to
`45202aefa4473f755f5951e61994c322142e74e21ee332bfe416911ff3af6bcc`.

The semantic output is not equal:

| Measure | v35 | v36 |
| --- | ---: | ---: |
| qualification outcome | pass | rejected |
| vectorized Programs | 1,088 | 1,088 |
| signatures | 21,711 | 21,710 |
| unique vectors | 9,075 | 9,075 |
| explicit function omissions | 1 | 2 |
| vector-hash collisions | 0 | 0 |
| semantic SHA-256 | `51270f1a…4210b` | `54d4f89f…54e0d` |

The stable omission was `ctr_update` in
`0915-libdefault-lib-drbg_ctr.o`; both runs report that the decompiler process
died. The new v36 omission was `ossl_prov_get_keymgmt_new` at address
`00000000000100b0` in `0932-libdefault-lib-endecoder_common.o`. That Program
changed from 11 signatures, 144 feature entries and 12 call-graph edges to 10,
127 and 11. Its v36 log records a null dereference in
`SettingsDBAdapterV1.getNameIndex` on `Analysis-pool-3-thread-5` because
`nameStringMap` was null.

### Experimental methodology

The v35/v36 comparison began as a retrospective paired observation. It was
followed by a controlled frozen-project experiment that fixed and checked the
following layers separately:

1. **Declared identity:** exact library, version, route, treatment, language,
   compiler specification, analysis policy and source cell.
2. **Input population:** ordered object identities, bytes and SHA-256 digest.
3. **Runtime and implementation:** Ghidra, Java, JVM arguments and every relevant
   capture-module digest.
4. **Analyzed state:** byte-level project-tree identity plus a canonical logical
   Program/function inventory.
5. **BSim semantics:** emitted and omitted functions, full vectors, per-Program
   semantic digests, feature counts and call graph.
6. **Storage and publication:** H2 round trip, bundle, provenance and final cell
   seal when the semantic gate permits them.

This layering matters. The two fresh project trees have the same file and
directory counts but different byte-level hashes and sizes:

- v35: 2,228 files, 1,183 directories, 1,735,551,364 bytes,
  SHA-256 `d5546203…8412c`;
- v36: 2,228 files, 1,183 directories, 1,735,518,596 bytes,
  SHA-256 `847a044c…baf8`.

The canonical logical Program inventories are equal, and 1,087 of 1,088
vectorized Program summaries have the same semantic digest and counts. The
first observed **semantic** difference is therefore one Program during BSim
signature generation. The byte-variable project state and the campaign source
authority difference mean the pair does not prove intrinsic randomness. The
concurrent null-state exception is a strong causal lead, not a completed causal
demonstration.

A prospective follow-up used the same sealed object inventory and one sealed
execution implementation for every trial. It deep-copied the v35 and v36
frozen projects, alternated arms, retained each trial and compared exact
per-function observations. The untreated four-core screen and both attempted
core restrictions continued to produce random extra omissions. The logs
localized those omissions to partially initialized maps in
`SettingsDBAdapterV1.initNameMaps` and, once,
`CallingConventionDBAdapterV0.populateCache`.

The final causal treatment was deliberately narrow:

1. add Java method synchronization to those two lazy cache initializers;
2. rebuild only `SoftwareModeling.jar` and its matching embedded source ZIP;
3. retain the normal four-active-processor, five-thread Ghidra pool rather than
   serializing the workload; and
4. run three trials from each frozen-project arm in alternating order.

The number of repeats must be chosen from a predeclared event rate, not folklore.
Ten repeats are a useful screen, not a stability proof. Even 30 clean repeats
would leave a one-sided 95% upper event-rate bound of approximately 9.5%.

### Solution

There are two different meanings of “solution” here.

The **detection and containment solution is working**:

- v36 did not silently pass because its second omission exceeded the reviewed
  one-omission/100-ppm authority;
- the failure preserved the Program inventory, semantic summary, logs and fresh
  project rather than restarting over them;
- v35 and v36 remain separate evidence populations; and
- the compact receipt
  [`benchmarks/bsim-openssl-repeatability-v35-v36-2026-11-13.toml`](../../benchmarks/bsim-openssl-repeatability-v35-v36-2026-11-13.toml)
  pins the decisive identities, paths and hashes.

The **causal producer solution is established for this named defect**. All six
patched trials emitted 21,711 signatures, 9,075 unique vectors and exactly the
one pre-existing `ctr_update` omission. Every trial had semantic SHA-256
`51270f1a3e69141df10d9e03d74715657332567f6b0350997b459b7e2ee4210b`.
The three v36-arm trials converged to the admitted v35 baseline rather than the
failed v36 observation. No omission threshold was raised and no passing repeat
was selected from a variable population.

The exact patch, original and patched JAR/source digests and six-trial receipt
are pinned in
[`bsim-openssl-cache-race-patch-v38-2026-11-14.toml`](../../benchmarks/bsim-openssl-cache-race-patch-v38-2026-11-14.toml).

The immediate operational rule is therefore: quarantine the divergent cell,
preserve both attempts, and reuse only an exact independently admitted artifact.

### Overall results

This example proves four useful things:

1. The BSim semantic gate detects a one-function loss that total Program count
   and unique-vector count would miss.
2. The evidence is localized to one named eligible function and one Program,
   rather than a vague “canary failed.”
3. The exception was caused by readers observing one lazily initialized map
   before its paired map was published; synchronizing both initializers removed
   the observed variation without reducing parallelism.
4. The mitigation is proven for this OpenSSL frozen-project screen, but HPC
   scaling must still preserve repeat evidence for other libraries, analysis
   routes and Ghidra versions.

The complete raw roots remain intact at:

- `var/fidb-bsim/c10-bsim-fresh-sealed-generation-v35`;
- `var/fidb-bsim/c10-bsim-fresh-sealed-generation-v36`.

At recording time they occupied approximately 2.24 GB and 2.17 GB respectively.
The normal retention collector does not classify these BSim qualification roots,
and fresh BSim capture forbids pruning its work tree before the wider retention
gates are integrated. They must not be manually cleaned as scratch.

## Production follow-through: OpenSSL BSim v38

### Problem

The controlled six-trial experiment established a causal treatment for one
Ghidra 12.2 MIPS cache race. It did not answer whether the sealed runtime would
produce admissible results across the six remaining OpenSSL production cells:
three MIPS big-endian O0 routes and three ARM little-endian O3 routes.

### Experimental methodology

V38 admitted exactly those six cells under one plan, one runtime manifest, one
arm receipt and one batch admission. Six workers started together. A
cell-local capture failure could retry once and then quarantine; a successful
cell was sealed and could not be selected again. Authority, runtime,
publication or unknown failures would still pause the campaign.

Every attempt retained the exact source-cell seal, staged and imported Program
inventories, full official signature XML, compact vector index, semantic
summary, Ghidra logs and worker identity. Successful cells additionally passed
independent normalization, H2 round trip, vector admission, bundle reopen and
atomic publication. The complete observation is pinned in
[`bsim-openssl-production-v38-2026-11-14.toml`](../../benchmarks/bsim-openssl-production-v38-2026-11-14.toml).

### Solution

The production failure policy worked as designed: the three passing MIPS cells
were published once, while only the three ARM failures retried. After the second
failure each ARM cell acquired its own quarantine and the queue ended idle,
unpaused and lease-free. No omission threshold was raised, no failed output was
relabeled, and no successful work was discarded.

The run also exposed a reporting bug. A Program that emitted nearly all of its
functions but missed one was labelled `zero-signature`, so five real errors
could be reported as 151 unexplained errors. This did not affect the quarantine
decision. The post-campaign implementation now records such a Program as
`incomplete-vectorized`, retains only its exact missing/unexpected functions and
writes reconciliation evidence before admission rejects the cell.

### Overall results

| Result | Observation |
| --- | --- |
| Published | 3/6 v38 cells, all MIPS; 21,711 signatures each. |
| Quarantined | 3/6 v38 cells, all ARM; the exact missing set repeated in both attempts. |
| Residual nondeterminism | The generic ARM lane kept 15,093 signatures and 7,410 unique vectors but changed the vector for `d2i_PKCS8_PRIV_KEY_INFO` by one feature. |
| Corpus coverage | 219/222 reviewed OpenSSL cells are now published (98.65%); three ARM O3 cells remain absent. |
| Wall time | The first six-way wave took about 28.5 minutes; the three-cell retry took another 28.5 minutes; total execution was about 58 minutes. |
| Worker resources | Service peaks were 4.1–6.0 GiB RAM and up to 1.1 GiB swap; six workers consumed only about two CPU cores on average during the first wave. |
| Safe HPC envelope | Plan 6–8 GiB per active cell worker until memory is reduced; scale by independent cells, not by giving one Ghidra process hundreds of cores. |
| Retained storage | V38 occupies about 17 GiB: 15 GiB of production-attempt evidence, 1.8 GiB of qualification evidence and only 44 MiB of sealed publications. |

The repeated ARM omissions are not the repaired cache race. Ghidra logged
`Bad instruction count exceeded` and inability to generate p-code for the same
named functions in both attempts. They are a separate architecture/tool-path
problem. The one-feature vector change further demonstrates that equal counts
and equal missing sets are not semantic equivalence.

### Operational takeaways

The expensive part was making each result defensible, not writing the final
BSim bundle. Each sealed publication is about 15 MiB and its signature bundle
about 1.6 MiB, but the retained analyzed project and attempt evidence consume
roughly 1.6–1.8 GiB per attempt. Wide HPC production therefore needs a reviewed
retention tier that preserves compact semantic/provenance evidence while moving
or expiring bulky analyzed projects only after repeatability and recovery gates
allow it. At the current retention boundary, 1,000 cells imply roughly 1.5–1.8
TiB before retries; 10,000 is not operationally credible.

Canaries are valuable when they answer a predeclared question. Here they found
a real Ghidra race and proved its narrow patch. Repeating generic canaries after
an unchanged authority did not add equivalent information. Future campaigns
should budget one typed path canary, one representative semantic qualification
per changed runtime/route stratum, and a separately declared repeatability
experiment only when testing a nondeterminism hypothesis. A restart or worker
replacement under unchanged sealed authority should not trigger the full suite.

The worker model scaled by independent cells, but not by cores inside one cell.
The initial six-way wave completed six attempts in 28.5 minutes, equivalent to
12.6 cell-attempts/hour, while using about two CPU cores on average and reaching
6 GiB RAM plus swap in one worker. The next optimization target is therefore
Ghidra stage parallelism, memory and worker lifecycle—not simply allocating
more cores. The successful-cell preservation and failure-only retry behavior is
now the correct canonical campaign behavior.

## Complete project register

The register uses four status words:

- **solved** — a cause or false comparison was corrected and has a regression
  test or exact repeat result;
- **contained** — exact evidence can be reused safely, but fresh regeneration is
  not proven repeatable;
- **detected** — the pipeline fails closed and preserves the difference;
- **open** — the causal mechanism or acceptable mitigation remains unproven.

### Observed producer nondeterminism and non-repeatability

| ID | Problem | Method and result | Status | Precise evidence |
| --- | --- | --- | --- | --- |
| ND-01 | OpenSSL SH4 FID semantics changed from identical object bytes. | Five observations at outer worker counts 1, 10, 20 and 29 produced five ledger hashes; 1,107 selected objects were fixed and five named functions were unstable. This rejected outer worker count as the cause. | detected, open | [`pipeline-reproducibility-reference-host-2026-09-03.toml`](../../benchmarks/pipeline-reproducibility-reference-host-2026-09-03.toml), section `sh4_gcc_13`; [repeatability study §5.3](fid-production-repeatability-study.md#53-openssl-sh4-a-known-unstable-sentinel). |
| ND-02 | Expat FID semantics changed under fixed-object fresh analysis. | Eight repeats of the same eight objects produced eight tuple populations; pairwise Jaccard was 78.616%–95.862%. Three isolated `xmltok.o` repeats also all differed, ruling out multi-object enumeration as necessary. | contained, open | [`fid-production-repeatability-pilot-2026-10-03.toml`](../../benchmarks/fid-production-repeatability-pilot-2026-10-03.toml); [pilot “Fresh Expat analysis”](fid-production-repeatability-pilot-2026-10-03.md#fresh-expat-analysis) and [“Isolating xmltok.o”](fid-production-repeatability-pilot-2026-10-03.md#isolating-xmltoko). |
| ND-03 | FIDB and FIDBF bytes varied when canonical FID semantics were stable. | Ten populations from one frozen Expat project had one exact ledger but ten distinct FIDB and ten distinct FIDBF hashes. A MIPS negative control also had one ledger and ten FIDB hashes. | semantically contained; byte reproducibility open | [pilot “Frozen-project population”](fid-production-repeatability-pilot-2026-10-03.md#frozen-project-population) and [stable negative control](fid-production-repeatability-pilot-2026-10-03.md#stable-negative-control). |
| ND-04 | PyGhidra core-limit settings were believed active but were shadowed by later empty launch properties. | The final JVM arguments and effective Ghidra pool were instrumented. An exact override produced a one-thread pool. Two-thread analysis was slower and still non-repeatable; one-thread analysis timed out. | launch observability solved; semantic cause open | [pilot “Runtime-control finding”](fid-production-repeatability-pilot-2026-10-03.md#runtime-control-finding); commit `0ff50da135edb1a5cd47557ae68f451b0c869541`. |
| ND-05 | The LLVM-MinGW Windows build route changed object bytes across rebuilds. | 1,100 of 1,139 object hashes changed across observations, but all three canonical FID signature ledgers were identical. Artifact identity and semantic identity are now reported separately. | detected and semantically contained; binary-byte cause open | [`pipeline-reproducibility-reference-host-2026-09-03.toml`](../../benchmarks/pipeline-reproducibility-reference-host-2026-09-03.toml), section `windows_llvm_mingw_current`. |
| ND-06 | OpenSSL MIPS BSim v35/v36 changed by one emitted function. | Untreated and core-restricted frozen-project trials produced random omissions at two partially initialized Ghidra maps. Synchronizing the two lazy initializers yielded one exact semantic result in 6/6 normal-parallel trials across both arms. | solved for the named Ghidra 12.2 cache race; wider producer scope remains unproven | [worked example](#worked-example-openssl-bsim-v35-versus-v36); [`bsim-openssl-repeatability-v35-v36-2026-11-13.toml`](../../benchmarks/bsim-openssl-repeatability-v35-v36-2026-11-13.toml); [`bsim-openssl-cache-race-patch-v38-2026-11-14.toml`](../../benchmarks/bsim-openssl-cache-race-patch-v38-2026-11-14.toml). |
| ND-07 | OpenSSL ARM O3 production BSim failed repeatable function reconciliation, and one lane changed a vector despite equal counts. | All three lanes repeated the same 5–6 missing functions across two attempts. GCC 12 and GCC 13 repeated exact semantics; the generic GCC lane changed one feature in `d2i_PKCS8_PRIV_KEY_INFO` while retaining 15,093 signatures and 7,410 unique vectors. Every attempt remained quarantined. | deterministic ARM generator failures detected; residual vector nondeterminism open | [production follow-through](#production-follow-through-openssl-bsim-v38); [`bsim-openssl-production-v38-2026-11-14.toml`](../../benchmarks/bsim-openssl-production-v38-2026-11-14.toml). |

These are the recorded producer-level cases. None has a proven universal
fresh-analysis cure. ND-06 now has a causal treatment for its exact Ghidra 12.2
cache race, while ND-07 demonstrates that ARM producer failures and wider vector
repeatability remain separate open problems; ND-03 has a reliable semantic
comparison and exact-artifact reuse strategy; ND-04 has a solved observability
defect, but its tested core
restrictions did not cure FID semantic drift.

### Determinism defects and comparison errors that were solved in project code

| ID | Problem | Solution and example | Result and reference |
| --- | --- | --- | --- |
| SD-01 | Width replay comparison collapsed object bytes, FIDB bytes and coarse FID counts into one “reproducibility” result. | Split the report into artifact bytes, container bytes and FID semantics, with stable keyed ordering. Example: a changed MinGW object can now coexist with a matching semantic ledger. | solved in commit `6dc7dfb5bf13165d27da804a30e6b01ed90adcb5`; regression in `tests/test_width_run.py`. |
| SD-02 | Portable C10 export construction needed byte-stable ordering and metadata. | Sort artifacts and catalogue rows, normalize archive metadata, serialize canonical JSON, reopen the archive and test two builds for identical package SHA-256. | solved for a fixed admitted payload in commit `22359d1f0c2f4a536467601c0692530941cd052a`; `tests/test_database_export.py::test_build_is_reproducible_and_contains_catalogue_quality_and_raw_fidbf`. This does not make newly regenerated FIDBF inputs stable. |
| SD-03 | Reference-form comparisons could drift with live inputs or ordering. | Verify and freeze exact archive/linked/union inputs, sort deterministic deltas and bind the result. | solved in commit `b23e445988912e07be6fd63ff29552f4fbe51eb1`; `tests/test_fid_reference_comparison.py::test_freeze_verifies_inputs_and_emits_deterministic_deltas`. |
| SD-04 | Validation aggregation needed stable report selection and serialization. | Aggregate exact reports in canonical order and emit sorted JSON; repeat writes are compared in tests. | solved in commit `ae639b3b37dba3c62b47bbcb9cddd0ee0bb84f19`; `tests/test_validation_aggregate.py::test_aggregates_exact_reports_and_writes_reproducibly`. |
| SD-05 | Queued width routes could resolve through a non-canonical path. | Resolve the queued cell against reviewed route authority and reject mismatched or ambiguous projections. | solved in commit `a215ee570d462d61ce261bd538bc57689fb8fe8d`; regression in `tests/test_cell_runner.py`. |
| SD-06 | Re-running an already completed validation could create a different operational outcome rather than resume safely. | Make terminal validation resume idempotent and verify existing evidence before returning. | solved in commit `9cb58b4b9bab11c99e8f0eb4cef97d712a44ba63`; regression in `tests/test_machine_validation_runner.py`. |
| SD-07 | Qualification digest refresh invited manual, order-sensitive edits. | Add an explicit atomic, idempotent refresh that accepts only the canonical gate table and preserves all unrelated bytes. | solved in commit `03ee66db741bdadb394d6161fd95b21caae5314b`; `tests/test_qualification_pipeline.py::test_manual_plan_gate_refresh_is_explicit_atomic_and_idempotent`. |
| SD-08 | Promoted queue plan pins could be refreshed by hand or against a different resolved queue. | Add a read-only-first, exact-plan refresh that refuses armed or non-canonical queues. | solved in commit `f3f161389edabcd3678277c5a496e16642c2d10c`; regression in `tests/test_queue_authority.py`. |
| SD-09 | Concurrent workers could shorten a reviewed Ghidra stall boundary through object-specific state. | Make watchdog progress/stall handling concurrency-safe and prevent object overrides from shortening or inventing queue policy. | solved in commit `bbfc77fda2fb4691afb23b825e067505facdcfbf0`; regressions in `tests/test_stage_watchdog.py`. This controls termination behavior, not Ghidra semantics. |
| SD-10 | BSim success could be inferred from process exit, counts or incomplete reconciliation. | Require exact Program mapping, per-function omissions, normalized full vectors, zero hash/full-vector conflicts, H2 round trip, bundle reopen and a relationship-complete cell seal. Example: v36 exited zero but was rejected for its second omission. | detector solved across the sealed BSim capture path; current contract is summarized in [`agent-runbook.md`](../operations/agent-runbook.md#v21-openssl-restart-boundary). The underlying producer drift remains open. |

### Preventive controls, not evidence that the producer is deterministic

The following work removes ordinary uncontrolled variation and is essential for
interpreting experiments, but it must not be counted as a solved Ghidra
nondeterminism case:

- pinned toolchain-pack profiles and canonical catalogue digests, commit
  `5a576f0fb9d909a15fdc0260244451d299e6dbe1`;
- a deterministic GNU source mirror, commit
  `0964876fc8b3e06f3e432475a3f33a35b864ed71`;
- deterministic libcurl feature selection by disabling LDAP discovery, commit
  `d727b181adcf09f5f3028a223a93581ae496cd32`;
- repeatable recipe-qualification canaries, commit
  `7bde394dfa1c89b13b5c0fd6cc9bea76be75b2bd`;
- deterministic C10 materialization tests and generated authorities, including
  commits `482649d0e84858a8a81558b5ad129d3691a2256b` and
  `a9b5e2f7ed501024235acbc87ba105be367cee95`; and
- sealed BSim Ghidra, Java, Python, source-module, unit and cgroup identities,
  described in the [BSim runbook boundary](../operations/agent-runbook.md#v21-openssl-restart-boundary).

These controls answer “did the declared environment drift?” They do not answer
“will the same Ghidra analysis schedule recover and hash the same functions?”

### Important negative and separating controls

The project also has evidence that instability is not universal and that layers
can be separated:

- Protobuf MIPS: ten fresh-JVM companion runs produced one exact 83-row FID
  ledger and ten distinct FIDB containers.
- Frozen Expat project: ten fresh JVMs produced one exact 307-row ledger in a
  mean 1.196 seconds, while all containers differed.
- OpenSSL SH4: identical objects differed at the semantic ledger layer even at
  one outer worker, so outer campaign concurrency was not causal.
- LLVM-MinGW: object bytes differed while the canonical FID ledger remained
  equal, proving that binary-byte reproducibility and semantic repeatability are
  different questions.
- Staged Python and Rust supervisors reproduced the reference canonical FID
  records on the tested OpenSSL workload, showing that scheduler implementation
  was not the observed semantic differentiator there; see
  [`staged-backends-reference-host-2026-09-03.toml`](../../benchmarks/staged-backends-reference-host-2026-09-03.toml).

## What the many BSim generations did—and did not—mean

The succession from v6 onward should not be read as thirty attempts to solve
semantic nondeterminism. Most generations fixed deterministic proof-chain,
schema or operational-boundary defects: imported-versus-vectorized Program
denominators, executable-MD5 aliases, terminal evidence lost to systemd garbage
collection, missing cgroup arguments, incorrect schema assumptions, runtime
sealing and quarantine/continuation behavior.

Those fixes were necessary to make a semantic divergence observable and
defensible. They did not establish that Ghidra produces the same vectors twice.
The v35/v36 pair is the first current-generation OpenSSL observation that makes
the remaining semantic issue concrete at one named function under the sealed
capture contract.

The durable history of those generation-specific boundaries is the
[`agent runbook`](../operations/agent-runbook.md#v21-openssl-restart-boundary).
Operational defects should remain in that runbook; scientific repeatability
claims belong in this report and in compact benchmark receipts.

## HPC experimental contract

HPC should amplify a well-specified experiment, not erase independent attempts
behind one final database. Each FID or BSim stratum must retain the following
layers independently:

| Layer | Required evidence |
| --- | --- |
| H0 declared inputs | library/version, source and object digests, route, treatment, language, compiler specification, analysis policy, import order |
| H1 execution | Ghidra/Java/Python manifests, JVM arguments, effective processor/pool counts, worker/cgroup limits, host and trial ID |
| H2 analyzed state | project-tree digest, logical Program inventory, per-function entry/name/body/eligibility, analyzer errors |
| H3 producer semantics | FID canonical tuple set/multiset or BSim full vectors, explicit omissions, feature and call-graph records, collision checks |
| H4 storage | FIDB/FIDBF/H2/bundle hashes and reopen/round-trip receipts, reported separately from semantics |
| H5 decisions | frozen native query results, attribution/ambiguity/no-match, precision and recall against independent truth |

The minimum programme is:

1. **Comparator qualification.** Mutate one known field at every layer and prove
   the comparator detects it. Include duplicate names and executable-MD5 aliases.
2. **Frozen-project replay.** Re-run FID population or BSim `generatesigs` from
   copied immutable analyzed projects. Never open source evidence in place.
3. **Fixed-object fresh analysis.** Repeat the exact object set in fresh projects
   with a single sealed implementation. Use a stable negative control, known
   unstable FID sentinels and the new OpenSSL BSim sentinel.
4. **Randomized factor screen.** Block and randomize effective core count,
   analyzer pool, import order, JVM choice, node and load. Verify the effective
   setting inside every trial.
5. **Clean-build repeatability.** Only after fixed-object behavior is understood,
   repeat source extraction and compilation to separate build variation from
   analysis variation.
6. **Downstream equivalence.** Run the same native query and independent truth
   suite against every candidate. Counts and digest equality are triage, not a
   recall or attribution result.

Trials must be append-only, uniquely identified and independently sealed.
Failures, timeouts and retries remain members of the experimental population.
Do not replace a failed trial with a passing rerun, pool rates across unrelated
lanes, or widen omission thresholds in response to observed failures.

### HPC admission decision

| Proposed claim | Decision now |
| --- | --- |
| Scale deterministic build/queue orchestration | go, with current pins and evidence seals |
| Reuse one exact independently admitted database | go, with retention and provenance |
| Regenerate equivalent FID/BSim semantics from the same objects | no-go as a general claim |
| Assume more nodes/cores preserve semantics | no-go until the factor experiment passes per stratum |
| Run a repeatability campaign on HPC | go; this is the recommended first HPC workload |
| Treat no match as proof of absence | no-go |

## Evidence preservation and audit scope

This audit covers the tracked repository history reachable through `git --all`
at revision `6e9091eefb9840efe92457e3823f169ff58fce24`, tracked research and benchmark
receipts, the operational runbook, tests named above, and the retained local
v35/v36 BSim roots. It inventories every repository case explicitly described
as deterministic, reproducible, repeatable, canonical, stable or
nondeterministic and then separates producer findings from control-plane work.

It cannot recover unrecorded observations, deleted/unreachable history or raw
evidence that has already been discarded. A normal use of sorting or atomic
writes is not listed unless it closes a documented comparison or execution
boundary.

The previous full FID analysis and experimental design remain authoritative
background:

- [FID production repeatability study](fid-production-repeatability-study.md);
- [controlled pilot report](fid-production-repeatability-pilot-2026-10-03.md);
- [publication-style study package](../../studies/fid-production-repeatability/README.md).

This report supersedes any informal statement that “nondeterminism is solved.”
The accurate statement is: **the project has strong deterministic provenance,
several solved comparison/control defects, effective semantic drift detection,
and an unresolved fresh-analysis repeatability problem that must be measured by
stratum before HPC production.**
