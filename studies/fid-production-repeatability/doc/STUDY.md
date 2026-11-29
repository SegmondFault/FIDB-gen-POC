# FID production repeatability and the viability of FIDB Factory

## Abstract

Repeated Ghidra Function ID production was tested with retained, byte-fixed
inputs. Eight fresh analyses of the same eight Expat object files produced the
same counts and the same number of unique signatures, but eight distinct
canonical signature populations. The behavior was reproduced with one isolated
object, `xmltok.o`. In contrast, ten FID populations made from deep copies of one
already-analyzed Ghidra project produced an identical complete signature ledger,
while every serialized `.fidb` and `.fidbf` remained byte-distinct. A separate
MIPS companion control also produced an identical signature ledger in ten fresh
JVMs while its `.fidb` bytes changed.

The result is conclusive within its measured boundary: fresh analysis is not a
deterministic reconstruction mechanism for this Expat fixture, count equality
does not detect signature drift, and raw container hashes do not measure semantic
equivalence. It is not yet conclusive about native matching behavior, precision,
or recall because relationship-complete state, native query outcomes, and
independent truth were not measured.

The resulting project decision is a **conditional GO**. FIDB Factory is viable as
a precision-oriented, versioned, provenance-bound matching system that preserves
and deploys exact qualified artifacts. It is not viable as a completeness oracle,
as a system in which no-match proves absence, or as a pipeline that promises to
recreate a discarded database deterministically.

## 1. The viability question

The project does not need every eligible function to be found in order to be
useful. It needs enough correct, attributable matches to improve an analyst's
work, clear handling of ambiguity, known coverage boundaries, and a false-positive
rate appropriate to the task. That is a detection product, not a proof system.

The present findings narrow the defensible product promise.

| Product claim | Decision | Reason |
|---|---|---|
| “A qualified FID match is useful attribution evidence.” | **GO, subject to L7 validation** | Exact hashes remain strong evidence of reused compiled code, with ownership and collision controls. |
| “A versioned corpus can recover useful library code.” | **GO** | Existing studies and present production already return matches; recall can be improved and measured. |
| “No match means no library code is present.” | **NO-GO** | Reference coverage, recovery, eligibility, compilation sensitivity, ambiguity and thresholds all produce false negatives. |
| “One reference build covers every relevant compilation.” | **NO-GO** | Prior sensitivity work shows large compiler, optimization and policy effects. |
| “A discarded FIDB can be rebuilt later from the same objects.” | **NO-GO for the tested Expat stratum** | Fixed objects produced eight different L3 populations. |
| “Packed file equality is the semantic contract.” | **NO-GO** | Semantically stable controls had different `.fidb` and `.fidbf` bytes. |
| “The exact admitted artifact can be retained and reused.” | **GO** | This bypasses reconstruction risk and preserves the artifact actually qualified. |

If exhaustive function-level recall or deterministic regeneration is a hard
requirement, the project is not currently viable against that requirement. If
the goal is a high-confidence, measured signal that may abstain and may miss
code, the project remains viable.

## 2. Does nondeterminism imply that library code will always be missed?

No such universal conclusion follows from this pilot. The changed tuples are not
an independent source-level truth set, and their union is not a list of functions
that every individual database failed to contain. A recovered function body can
change its hash, one recovered body can split or merge, and duplicate handling can
change which row represents equivalent material. Without L2 truth mapping and L6
queries, a tuple present in one run and absent in another cannot automatically be
called a lost true match.

The safer operational conclusion is stronger in a different way: **the system
must assume a non-zero false-negative rate**. Even if analysis repeatability were
perfect, a function may still be missed because:

- its library or version is absent from the corpus;
- the deployed binary was built with a compiler, optimization or hardening
  treatment not represented by the reference candidate;
- Ghidra does not recover the function, recovers a different body, or excludes it;
- the function is too small, ambiguous, duplicated, or otherwise unsuitable for
  FID;
- its exact hash is absent even though related library code is represented; or
- the native score or acceptance threshold yields no accepted match.

The user's earlier sensitivity study makes this distinction concrete. Repeat
controls retained 100% of full and specific hashes **among functions hashable in
both arms**, but only 70.72% of tracked macOS/ARM64 truth opportunities and
86.06% of Windows/x86-64 opportunities were hashable in both arms; ARM32 was
99.98%. The tracked
[C10 comparison receipt](../../../validation/evidence/c10-reference-form-comparison-v1.json)
separately records 66.8553% archive-only recall and, on its linked synthetic
harness, 91.4634% recall and 99.0392% precision with 96.4184% truth coverage.
Those are not results of this pilot and should not be generalized to new routes,
but they are bounded evidence of both real utility and incompleteness: high
precision and useful recall on that fixture, with truth still outside the
recovered or accepted envelope.

Therefore the likely long-run state is not “every database always misses the same
code.” It is “some code will remain outside the qualified detection envelope, and
the envelope changes with route, version, reference form and analysis.” That is
manageable if misses are measured and no-match remains an abstention. It is fatal
only if the product promise is completeness.

## 3. Questions and layers

The experiment asked:

1. Does the same retained object population reproduce the same exported FID
   signature population?
2. If it does not, is the first observed difference upstream in import/analysis,
   during FID population from fixed analyzed state, or only in storage?
3. Does an exact reduction in Ghidra's analysis pool eliminate the observed
   difference at acceptable cost?

The answers depend on which layer is compared.

| Layer | Meaning | Pilot status |
|---|---|---|
| L1 | exact ordered input objects | Fixed for Expat |
| L2 | recovered analyzed program | Not fully exported; boundary localized indirectly |
| L3 | canonical signature set/multiset and ledger rows | Measured |
| L4 | complete native relationships, flags and duplicate semantics | **Untested** |
| L5 | serialized container bytes | Measured |
| L6 | native candidates, scores, accepted owner/name and abstention | **Untested** |
| L7 | truth coverage, precision, recall and false-positive rate | **Untested** |

The five-field L3 tuple is `(language, full_hash, specific_hash,
specific_hash_additional_size, code_unit_size)`. The full ledger also retains
`name` and `domain_path`. It does not retain every parent/child relation and flag
used by native FID scoring, so even an exact full ledger is not an L4 proof.

## 4. Fixtures and execution

### 4.1 Expat

The principal fixture was Expat 2.8.4, `linux-x86-64-gcc`, `baseline_o2`, using
eight retained objects with manifest SHA-256
`69363b63056c7040b0f77f5cdce964ca338096e22ba4801d83a5b4bc3da00a73`.
Both historical exact-cell attempts retained the physical files, and the eight
files were rehashed independently.
The Expat and isolated-object trials used
`ghidra-default-diagnostics-v1`.

The full diagnostic manifest's object basenames are unnumbered. Production
normally uses numbered staging names, so the diagnostic fixed bytes, order and
names without replaying that production detail. The comparison remains a valid
fixed-input pilot, but it is not an exact production-path replay.

The isolated manifest labels its copy `0008-xmltok.o`, but the 145,448-byte content and
SHA-256
`5d1b926b0a247734d3ccfed1a961593fe403b79a8f76927354a6bda672e9d1cf`
bind it to the full manifest's `xmltok.o`. The numbered form is a staging label,
not a separate compilation.

### 4.2 Stable contrast

The MIPS control used a retained Protobuf 36.1 object in ten fresh JVMs. It was
run through the older companion `fid_build_policy_oracle.py`, not the Expat
object-set oracle. That schema did not retain the same runtime fields and did not
export raw `.fidbf`; it is consequently a separating control, not a perfectly
symmetric experimental arm. It also used the separate
`ghidra-lsda-burst-20-per-minute-v1` diagnostic logging policy.

### 4.3 Runtime and provenance

The measured runtime used Ghidra 12.1.2 DEV, PyGhidra 3.1.0, Java 21.0.11,
Linux x86-64, `LC_ALL=C`, and `TZ=UTC`. Each completed trial ran in a fresh
Python/JVM process with an isolated Ghidra home.

The worktree already contained unrelated uncommitted changes. The diagnostic
harness evolved additively during the pilot. The core FID build path remained at
its recorded SHA-256, while the final diagnostic-script hashes do not identify
every early executed snapshot. The evidence is therefore bound by retained
input/output/runtime identities and the unchanged producer-path hash, not by a
claim of a clean-commit replay.

All reported harness wall times start after JVM startup. They compare the timed
analysis/population and export regions, not total process or queue latency.

## 5. Results

### 5.1 Same Expat objects, different signature populations

Eight fresh analyses each reported:

- 342 attempted functions;
- 307 added functions;
- 35 excluded functions;
- 307 ledger records; and
- 284 unique five-field tuples.

Despite those identical summaries, all eight tuple populations differed.

| Measure | Result |
|---|---:|
| Distinct tuple sets | 8/8 |
| All-run intersection / union | 247 / 409 |
| All-run tuple-set Jaccard | 60.391% |
| Pairwise Jaccard minimum | 78.616% |
| Pairwise Jaccard median | 82.344% |
| Pairwise Jaccard mean | 82.809% |
| Pairwise Jaccard maximum | 95.862% |
| Distinct `.fidb` / `.fidbf` | 8/8 / 8/8 |
| Mean measured time | 99.987 s |

The 28 pairwise values are correlated descriptions of eight independent builds,
not 28 independent trials. The 247-tuple intersection and 409-tuple union are a
stability envelope, not a proposed database construction rule and not a
truth-based recall calculation.

The eight runs were initially described as nominal “limit 4” and “limit 1”
groups. They were not valid concurrency arms. A launch-precedence audit found
that empty properties from Ghidra's launcher overrode `JAVA_TOOL_OPTIONS`; later
instrumentation on the same path reported the default pool of 10. The original
receipts did not record the effective pool directly, so the eight are combined
only as default-path baselines.

### 5.2 One object is sufficient

Three default-pool analyses of the isolated `xmltok.o` retained the same
`110 attempted / 97 added / 13 excluded` counts, 97 records and 89 unique tuples.
All three tuple populations differed. Their all-run intersection/union was
68/113 and their pairwise Jaccards were 93.478%, 61.818% and 61.818%.

This rules out multi-object enumeration and archive-member order as necessary
causes. It does not identify the responsible analyzer or internal scheduling
mechanism.

### 5.3 Fixed analyzed state produces a stable exported ledger

The already-analyzed project from the first full Expat trial was treated as
immutable source evidence. Each of ten trials deep-copied the project, opened
only the copy, sorted its eight program paths and populated a new FID database
without object import or auto-analysis.

The source stayed unchanged at 24 files, 15,995,977 bytes, with diagnostic tree
hash
`da86ef3da42e83ae8755360df608be888f08fd574e4f9797a6e744b35d6fc756`.
All ten trials produced the same 307-row complete ledger with SHA-256
`ee778ad268997dcd26db0be1c30ba2dca9347528ce6d5ce42252f64be618a73d`.
Every `.fidb` and every `.fidbf` was nevertheless byte-distinct.

Mean measured population time was 1.196 seconds, versus 99.987 seconds for full
analysis and population—about 84 times lower within the post-JVM timing scope.
This is strong localization evidence for this fixture: exported-tuple drift
arose upstream in import/analysis, while serialization remained byte-unstable
downstream of a stable exported population.

It does not show that the fixed project reproduces every native relationship,
score or query decision. L4 and L6 still need direct capture.

### 5.4 Smaller thread pools did not cure the fixture

Appending `-Dcpu.core.override=1` after Ghidra's launcher defaults produced a
verified property value and default pool size of 1 on a population-only run. A
full isolated analysis requested through that path exceeded the 360-second
cutoff. The failed run did not write a complete receipt, so its effective
property is not independently sealed; the timeout exit and partial directory
remain. A retained 861,044-byte, 6,230-line `application.log` (SHA-256
`115763b69ae88281df831ced764dd2f7487116ea357ebd5306fffa7ef24387f7`)
corroborates ongoing analysis from 14:38:49 to 14:44:35 UTC, approximately 346
seconds. It is evidence that work continued close to the cutoff, not an atomic
timeout receipt or sealed proof of the failed run's effective pool setting.

Three isolated analyses under a verified exact two-thread pool all completed,
but all three tuple populations differed. Their pairwise Jaccards ranged from
43.548% to 52.137%, the all-run intersection/union was 52/146, and mean measured
time was 250.436 seconds.

This rejects “set the pool to two” as a practical elimination strategy for the
fixture. The three sequential trials per arm do not establish a causal or
monotone relationship between concurrency and drift magnitude.

### 5.5 Stable MIPS contrast

Ten fresh-JVM MIPS runs each reported `103 / 87 / 16`, 83 ledger rows and 61
unique tuples. The ledger was exact in all ten runs, with SHA-256
`f87f871d90cda19b193d8563ce42641585742f44dfd77629bb4c1935e9a3533a`,
while all ten `.fidb` files differed.

This shows that signature repeatability is achievable under the shared producer
path and that storage non-repeatability is broader than observed signature drift.
Because the MIPS run used a companion wrapper and only one object, it does not
show that other routes are stable or supply a universal incidence estimate.

## 6. What is established

The evidence directly supports the following claims.

1. The tested Expat fixed-object workflow is not L3-repeatable under fresh
   analysis.
2. Equal attempt/add/exclude and unique-tuple counts can conceal material tuple
   differences.
3. The behavior can arise with one object; multi-object input order is not
   necessary.
4. Ten populations from one fixed analyzed project reproduced its complete
   exported ledger exactly.
5. `.fidb` and `.fidbf` byte inequality can occur when the exported ledger is
   exact.
6. A verified two-thread pool does not eliminate the observed behavior and has
   unacceptable measured cost for this fixture.
7. Signature drift is fixture-dependent in this pilot, not universal across
   every tested input.

## 7. What is not established

The pilot does not establish:

- which changing analyzed program is most correct;
- whether any observed L3 change modifies native candidates, scores or accepted
  owners;
- whether the Expat changes improve, harm or preserve precision and recall;
- whether one particular analyzer, Java collection order or host scheduling
  effect causes the drift;
- a production-wide probability of instability;
- that fixed projects are relationship-complete substitutes for admitted
  databases; or
- that any fixed repeat count certifies a low event rate.

Ten zero-event frozen-project repetitions produce a one-sided 95% binomial upper
bound of 25.89% only under an independent, identically distributed Bernoulli
model. Fresh processes do not prove independence on one sequentially used host.
The bound is a reminder that 10/10 is boundary-localization evidence, not a
rare-event certificate.

## 8. Managing rather than pretending to eliminate nondeterminism

The most reliable current circumvention is operational, not algorithmic.

### 8.1 Make the admitted artifact the deployable unit

An admitted release should contain the exact `.fidb`, `.fidbf`, object manifest,
signature ledger, seals, runtime provenance and quality receipt that were
qualified. Retention must be designed so those files are not deleted on the
assumption that the same logical build can regenerate them.

This contains reference-producer regeneration risk only. Query-side fresh
analysis may itself vary, and that boundary was not tested here. Stable consumer
behavior therefore requires both frozen-query comparisons across reference
candidates and separate repeated target analyses against one fixed reference.

A rebuilt database is a new candidate. It may replace a prior version only after
the same admission gates; it does not inherit qualification from nominally equal
source, objects or counts.

### 8.2 Version the result seen by consumers

Every query result should identify the exact database release and policy used.
That makes changes inspectable and permits rollback. Coverage statements should
be attached to a route, corpus version, query class and truth set, never to “FID”
in the abstract.

### 8.3 Treat frozen projects as selective provenance

Retaining a frozen analyzed project was highly useful here: it provided fast,
stable L3 regeneration and localized the changing boundary. It may be worth
retaining for high-value sentinels or releases. It must be deep-copied before
opening because Ghidra mutates indexes and journals. Until L4 and L6 are captured,
it is not a semantic replacement for the exact admitted database.

### 8.4 Use sentinels and sampled duplicates

For each qualified route and policy, production should interleave stable and
known-unstable sentinels and randomly duplicate a declared sample. Samples must be
powered for the event rate that matters; fixed folklore such as “repeat three
times” is inadequate. Failures and retries remain evidence rather than being
silently replaced.

### 8.5 Keep false negatives visible

Report the complete funnel:

1. all independent truth opportunities;
2. Ghidra-recovered functions;
3. FID-eligible/hashable functions;
4. reference-corpus coverage;
5. native candidates returned;
6. unique accepted matches, ambiguities and abstentions; and
7. TP, FP, FN and TN at the declared library-owner granularity.

Conditional accuracy among returned matches must not be labeled recall. A
no-match, exclusion and ambiguity are different outcomes and should remain
separate.

## 9. Coverage strategy for a viable project

The evidence favors a measured coverage portfolio rather than a single canonical
build.

- Prioritize popular and high-value libraries, but keep a planned refresh cycle
  because source versions and compiled forms change.
- Use the earlier sensitivity study to decide which compiler, optimization,
  architecture and hardening strata require separate candidates.
- Prefer linked reference forms where truth-based evaluation confirms their
  coverage advantage, while guarding against cross-library contamination.
- Add variants only when held-out positive and negative queries show a net gain.
  More signatures are not automatically better; collision, ambiguity and wrong
  ownership can rise.
- Combine FID with other evidence when available. Agreement with symbols,
  package metadata, strings, structural similarity or other detectors can improve
  confidence; disagreement should trigger abstention or analyst review.
- Preserve a hard wrong-owner gate. A confident false attribution is generally
  more damaging than an honest no-match.

Tuple intersection, union, medoid selection and multi-database voting are not
production fixes yet. Intersection can worsen recall, union can inflate conflicts
and false positives, and a medoid can reward a common no-match pattern. Any such
rule needs a locked selection policy and a separate truth-labelled holdout.

## 10. Required next experiments

The shortest path from conditional GO to a production admission yardstick is:

1. Export relationship-complete L4 state, including parent/child edges, flags and
   duplicate resolution.
2. Run the same native L6 query suite against every existing Expat candidate and
   the frozen-project candidates using identical **frozen query projects**.
   Capture candidates, component scores, accepted owner/name, ambiguity and
   abstention. This isolates reference-side effects.
3. Separately repeat fresh analysis of the same target binaries and query them
   against one fixed admitted reference artifact. Query-side fresh-analysis
   repeatability is untested in this pilot; artifact retention does not contain
   it. This arm determines whether match, ambiguity or no-match outcomes move
   because the target program changed.
4. Evaluate those results against independent L7 truth, including all-truth
   coverage, wrong-owner events, precision, recall and negative-corpus FPR.
5. Add program-level L2 exports for `xmltok.o` to identify the first recovered
   body, instruction, symbol or reference difference.
6. Only after the impact is known, run randomized analyzer ablations. Likely
   candidates include parallel constant propagation, switch analysis and calling-
   convention identification, but none should be disabled in production merely
   to make output repeat.
7. Repeat the sentinel panel across important routes and versions. Do not pool a
   stable route with an unstable route to create a reassuring average.

The admission rule should require both a non-inferiority margin and an absolute
quality floor. Stability never compensates for poor recall or precision.

## 11. Final answer

The whole project remains viable, but its identity is now clearer.

FIDB Factory can be a useful, high-confidence and measurable library-code
detection system. It should expect misses, preserve abstention, broaden coverage
deliberately, and make every deployed database a versioned evidence artifact. It
should not claim that a database is complete or reproducible merely because the
same objects and counts were seen.

The immediate safe approach is to retain and reuse exact admitted artifacts while
building the L4/L6/L7 qualification suite. If that suite shows that the observed
L3 variation does not materially change decisions or truth-based quality, the
non-repeatability becomes a managed production property. If it shows unstable
wrong-owner decisions or unacceptable recall loss, the affected strata must be
quarantined until their analysis path is corrected or replaced.
