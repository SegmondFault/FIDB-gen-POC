# FID production repeatability pilot

Status: bounded diagnostic pilot, 2026-10-03.

This report follows the broader
[FID production repeatability study](fid-production-repeatability-study.md). It
records a fixed-input experiment on the retained Expat 2.8.4 x86-64/GCC/O2
sentinel. It is research evidence, not execution authority: no queue was armed,
resumed, or changed, and no generated candidate was admitted to production.

## Executive result

We can **contain** the observed non-repeatability now, but the stronger semantic
circumventions remain experiments until relationship-complete, native-query, and
truth-based quality gates exist. There is not yet evidence that FID generation
can always be made deterministic end to end.

1. The Expat result is not merely a changing file header. Eight fresh analyses
   of the same eight retained object files all kept the same
   `342 attempted / 307 added / 35 excluded` counts and 284 unique signature
   tuples, yet produced eight different canonical tuple populations. Pairwise
   tuple-set Jaccard ranged from 78.616% to 95.862%.
2. The behavior localizes to one object, `xmltok.o`. Three fresh analyses of
   that object alone kept `110 / 97 / 13` counts and 89 unique tuples, yet all
   three populations differed. Pairwise Jaccard ranged from 61.818% to 93.478%.
3. FID population from one **frozen analyzed Ghidra project** was stable in ten
   fresh JVMs: the complete 307-row signature ledger was byte-identical 10/10.
   Every packed `.fidb` and every raw `.fidbf` was nevertheless byte-distinct.
   This cleanly separates stable signature population from unstable storage
   serialization for this fixture.
4. The configured Ghidra core limit was not taking effect in the PyGhidra path.
   Ghidra's launch properties append empty `cpu.core.limit` and
   `cpu.core.override` properties after `JAVA_TOOL_OPTIONS`, shadowing the
   requested value. The measured default analysis pool was 10 threads.
5. An exact one-thread override was successfully applied and verified on the
   population-only path, but analysis of `xmltok.o` did not finish inside a
   six-minute cutoff. A verified two-thread pool completed, but all three
   repeats still differed, with 43.548%–52.137% pairwise tuple-set Jaccard and
   a 250-second mean runtime. Reducing the pool is not a practical fix on this
   evidence.
6. A separate MIPS negative control was stable at the signature layer in ten
   fresh JVMs while its ten `.fidb` containers were all different. The observed
   instability is therefore fixture-dependent in this pilot, not universal
   ledger randomness.

The production-ready containment is to preserve and reuse the exact immutable
admitted artifact set and its complete sealed attempt. A frozen analyzed project
is useful forensic evidence and reproduced this fixture's exported signature
population, but it is not yet a substitute for exact artifact reuse. Fresh
reanalysis must be treated as a new candidate rather than a deterministic
reconstruction, and counts or packed-file hashes cannot admit it.

## Project viability verdict

This is a **conditional go** for the wider project, with a narrower product
claim. FIDB generation remains viable as a versioned, precision-oriented
reference signal: it can return useful matches, support attribution, and add
evidence to a wider detector. It is not viable as a promise of complete
library-code coverage, deterministic regeneration from recipes, or proof of
absence when no match is returned.

On the current evidence, production planning should assume a non-zero residual
miss rate at corpus scale. That risk already exists independently of this pilot:
functions can be unrecovered, unhashable, absent from the chosen reference form,
changed by compilation or linking, or rejected/ambiguous at query time. The
repeatability finding adds another possible source of misses because fresh
analysis can change which signatures enter a candidate database. This pilot did
not run native queries against every candidate, so it does **not** quantify the
incremental recall loss caused by that last mechanism, prove that every binary
will have a miss, or show that every changed tuple affects a decision.

The existing C10 fixed synthetic harness is evidence for both sides of the
verdict: linked references reached 91.4634% recall and 99.0392% precision on the
labelled truth population, so FID supplied substantial useful signal, while the
sub-100% recall directly rejects completeness in that tested setting. Those
figures are conditional on 96.4184% truth coverage and are not ecological or
end-to-end producer-recovery rates.

The practical architecture is therefore “useful positive evidence with explicit
abstention,” not “complete inventory.” If complete code coverage or a sound
negative answer is a project requirement, FID alone is a no-go and must be
combined with independently qualified complementary evidence. If the requirement
is measurable incremental detection value at an acceptable precision/recall and
cost, the project remains viable—but only after relationship-complete native
query and independent truth gates establish that value for each admitted
stratum.

| Intended project claim | Verdict from current evidence |
| --- | --- |
| Preserve and query one exact, admitted artifact set | **Go**, with versioned provenance and retention |
| Useful positive signal in a wider detector | **Conditional go**, after native-query and truth qualification |
| Fresh reanalysis reconstructs the same database | **No-go** |
| FID alone gives complete library-code coverage | **No-go** |
| No FID match proves library code is absent | **No-go** |
| Frozen-project repopulation or multi-run aggregation is a production cure | **Experimental** |

## Question and comparison contract

The pilot asks three narrower questions:

- Does the same retained object population reproduce the same FID signature
  population?
- If not, is the first observed difference in analysis or in FID population?
- Can a runtime restriction eliminate the difference at acceptable cost?

The primary comparison is the canonical five-field tuple
`(language, full_hash, specific_hash, specific_hash_additional_size,
code_unit_size)`, as both a set and a multiset. Full seven-field rows retain
`name` and `domain_path`. Counts and `.fidb`/`.fidbf` hashes are reported as
separate layers.

Current ledgers do not contain the complete native FID relationship graph.
Consequently, exact ledger equality does not yet prove identical native scores,
candidate names, owner decisions, precision, or recall. Those require the same
frozen native query suite against every candidate.

## Fixed inputs

The principal fixture is Expat 2.8.4, `linux-x86-64-gcc`, `baseline_o2`, with
eight retained object files. Both historical exact-cell attempts retain the
physical files; all eight files were independently rehashed and compared equal.
The diagnostic object-set manifest has SHA-256
`69363b63056c7040b0f77f5cdce964ca338096e22ba4801d83a5b4bc3da00a73`.
The diagnostic imports used the source object basenames rather than production's
`0001-` through `0008-` staged prefixes. The experiment is a valid fixed-input
comparison, but it is not an exact replay of every production-path detail.

The isolated `xmltok.o` fixture is 145,448 bytes with SHA-256 beginning
`5d1b926b`; its manifest SHA-256 is
`ca29ca59ec13c558a85e4742aff005bd268abc59fe90272c380857c8faed1420`.

The runtime was Ghidra 12.1.2 DEV, properties SHA-256
`6c9c4c2ea57918ad96e14e85d0ecb37fe6ccb4648f972bc62392629dbec8b45d`,
PyGhidra 3.1.0, Java 21.0.11, Linux x86-64, `LC_ALL=C`, and `TZ=UTC`.
Each trial used a fresh Python/JVM process and an isolated Ghidra home.
The Expat and isolated-`xmltok.o` arms used diagnostic policy
`ghidra-default-diagnostics-v1`; the companion MIPS control used
`ghidra-lsda-burst-20-per-minute-v1`.

The Git worktree already contained unrelated uncommitted work. The companion
receipt binds the retained inputs, outputs, and runtime identities. The
diagnostic harness evolved additively during the pilot: the FID build path in
`ghidra_fid.py` remained at the recorded SHA-256, while the diagnostic-script
hashes identify their final reviewed versions rather than every early executed
snapshot. This is not represented as a clean-commit reproduction authority.

## Results

### Stable negative control

Ten fresh-JVM analyses of one retained Protobuf MIPS32-LE object, through a
companion policy oracle using the same underlying analysis/FID implementation,
produced:

- exact `103 / 87 / 16` counts in every run;
- 83 ledger rows and 61 unique tuples in every run;
- one exact ledger hash in all ten runs; and
- ten distinct `.fidb` hashes.

Mean measured oracle time was 5.091 seconds. This confirms that canonical
signature repeatability is achievable through this companion path even though
raw database serialization is not.

### Fresh Expat analysis

The eight full-object repeats all had the same inputs, counts, record count, and
unique-tuple count. Their results were:

| Measure | Result |
| --- | ---: |
| independent fresh analyses | 8 |
| exact tuple populations | 0/8 repeated; 8 distinct |
| all-run tuple intersection / union | 247 / 409 |
| all-run tuple-set Jaccard | 60.391% |
| pairwise tuple-set Jaccard, minimum | 78.616% |
| pairwise tuple-set Jaccard, median | 82.344% |
| pairwise tuple-set Jaccard, mean | 82.809% |
| pairwise tuple-set Jaccard, maximum | 95.862% |
| distinct `.fidb` / `.fidbf` hashes | 8 / 8 |
| mean analysis-and-population time | 99.987 s |

The 28 pairwise values are correlated comparisons of eight independent builds;
they are not 28 independent trials. The all-run intersection/union is a
descriptive stability envelope, not a proposed database construction rule.

The eight runs were originally launched in nominal “limit 4” and “limit 1”
groups. Post-run inspection showed that neither environment-only setting took
effect. They are therefore combined here as default-pool baselines and must not
be used to infer a concurrency effect.

### Isolating `xmltok.o`

Three default-pool analyses of only `xmltok.o` produced identical
`110 / 97 / 13` counts, 97 ledger records, and 89 unique tuples. Nevertheless:

- all three tuple sets and full-row ledgers were distinct;
- all-run tuple intersection/union was 68/113, Jaccard 60.177%;
- pairwise tuple-set Jaccard values were 93.478%, 61.818%, and 61.818%; and
- all three `.fidb` and `.fidbf` hashes were distinct.

This rules out archive member order and multi-object enumeration as necessary
causes. The instability can arise while analyzing this one object.

### Frozen-project population

Trial 1's already-analyzed eight-program Ghidra project was treated as immutable
source evidence. Each population trial deep-copied the `.gpr` and `.rep`, opened
only the copy, sorted the eight `DomainFile` paths, and created a new FIDB without
object import or auto-analysis. The source snapshot stayed unchanged with 24
files, 15,995,977 bytes, and diagnostic tree hash
`da86ef3da42e83ae8755360df608be888f08fd574e4f9797a6e744b35d6fc756`.

| Measure | Result |
| --- | ---: |
| fresh JVM populations | 10 |
| exact counts | 10/10 (`342 / 307 / 35`) |
| exact complete seven-field ledger | 10/10 |
| ledger SHA-256 | `ee778ad2…618a73d` |
| exact `.fidb` bytes | 0/10 |
| exact `.fidbf` bytes | 0/10 |
| mean population time | 1.196 s |

One additional population under a verified exact one-thread Ghidra pool produced
the same ledger. The effective Java property was
`cpu.core.override=1`, and Ghidra reported a default pool size of 1.

For this fixture, freezing the analyzed project changes the recorded post-JVM
oracle phase from an approximately 100-second unstable analysis into an
approximately 1.2-second signature-stable population step—about 84 times faster.
The population timer excludes the project copy and both arms exclude JVM startup.
This is strong evidence
that the observed **exported-tuple** drift is upstream in import/analysis, not in
primitive hash export or FID population from that fixed analyzed state.

It does not prove that relationships, native query behavior, precision, or recall
are identical; the current ledger cannot express those stronger layers.

### Runtime-control finding

The installed Ghidra `launch.properties` supplies explicit empty
`-Dcpu.core.limit=` and `-Dcpu.core.override=` arguments. PyGhidra loads those
arguments and passes them explicitly after `JAVA_TOOL_OPTIONS`, so the empty
values win. A later instrumented run recorded 32 available processors and
Ghidra's default capped pool of 10 despite the environment's requested limit.

The diagnostic launcher now appends an explicit property after the defaults and
records the final JVM argument list, effective system properties, available
processors, and Ghidra pool size. With `cpu.core.override=1`, the reported pool
was exactly 1. A full `xmltok.o` reanalysis did not complete within 360 seconds,
versus 74.7–95.5 seconds for the default-pool isolated runs. Single-thread
analysis is therefore not admitted as a mitigation. The timeout is an
operator-observed exit status with a retained partial trial directory; because
no complete result receipt was written, the effective property for that failed
attempt is not independently sealed.

With a verified `cpu.core.override=2`, all three `xmltok.o` analyses completed
and retained the same `110 / 97 / 13` counts and 89 unique tuples per run, but
all three tuple populations differed:

| Measure | Verified two-thread result |
| --- | ---: |
| exact tuple populations | 0/3; 3 distinct |
| all-run tuple intersection / union | 52 / 146 |
| all-run tuple-set Jaccard | 35.616% |
| pairwise tuple-set Jaccard | 43.548%–52.137% |
| mean wall time | 250.436 s |
| distinct `.fidb` / `.fidbf` hashes | 3 / 3 |

This rejects “use two threads” as an elimination strategy for the tested
fixture. The small sequential sample does not establish that two threads cause
more drift than ten; it establishes only that the exact setting is slower and
still non-repeatable.

## Operational answer

### What can be done now

1. **Preserve and reuse the complete sealed attempt.** Reuse the exact immutable
   admitted `.fidb`, `.fidbf`, manifest, seal, and provenance under the supported
   retention policy. Do not promise that a later rebuild will reproduce either
   its bytes or its recovered signature population.
2. **Retain frozen projects selectively as diagnostic provenance.** For this one
   fixture, a copied frozen project reproduced the exported tuple ledger. It is
   not yet a relationship-complete semantic substitute for the admitted artifact
   set. Never open retained evidence in place or hard-link a writable trial to it;
   Ghidra mutates project indexes and journals. Any scaled retention or
   deduplication scheme needs its own supported, reviewed policy.
3. **Fix launch observability before further factor tests.** Put a declared core
   setting in PyGhidra's final launcher argument list and fail closed when its
   effective Java property or reported pool size differs. Preserve “limit” and
   exact “override” as distinct settings. Do not impose a new production override
   until its wall time and L4/L6/L7 quality are route-qualified.
4. **Use powered characterization and sentinels, not fixed repeat folklore.**
   Predeclare sample sizes by the event rate that matters, stratify by route,
   library, and analyzer path, and preserve every failure. Even 30 zero-event
   repeats only put the one-sided 95% upper bound at 9.50%. Once a stratum is
   qualified, routine production can use one sealed build plus interleaved gold
   sentinels and randomized duplicate sampling. Known-unstable strata remain
   quarantined or enter a preregistered candidate-quality experiment.
5. **Treat tuples as triage, not native admission.** Exact inputs and canonical
   tuple set/multiset comparisons locate drift. Final equivalence requires the
   relationship-complete native query suite and independent truth-based quality
   gates. Prospectively qualified L4/L6/L7 equivalence may make L3 drift
   operationally acceptable; exact L3 alone cannot admit a candidate.

### Qualification and routine production

```text
qualification:
  frozen inputs + powered sentinels
    -> tuple set/multiset triage
    -> relationship-complete frozen native queries
    -> independent all-truth quality and negative-corpus gates
    -> qualify or quarantine the exact stratum

routine qualified stratum:
  one build -> seal complete attempt -> randomized duplicate/sentinel sampling
            -> reuse exact immutable admitted artifact set
```

Truth-labelled wrong-owner changes at the policy's declared owner granularity
should be a hard gate; aliases and shared code must not be mislabeled as errors.
Report end-to-end recall over an independent all-truth denominator alongside
producer eligibility/hashability, reference coverage, no-match and ambiguity,
conditional returned accuracy, and negative-corpus false-positive rate. A
perfectly repeatable frozen project can faithfully preserve poor recall.

### Candidate selection and ensembles remain experiments

If a study needs one representative candidate, an actual sealed medoid is safer
than synthesizing a tuple database—but only after every eligible candidate passes
absolute precision/recall and non-inferiority gates. Its distance must count
no-match, ambiguity, and wrong-owner outcomes, and the locked selection rule must
be evaluated on a separate holdout; a medoid can otherwise reward a common
no-match failure.

Tuple intersection risks lost coverage. Tuple union may improve recall but risks
conflicts, false positives, and relationship distortion. External voting across
independently queried FIDBs is likewise unqualified: unanimity or majority can
worsen already-poor recall, while any-run voting can inflate false positives and
cost. Test any aggregation rule on held-out positives and negatives with native
scores, calibrated abstention, and measured runtime. Do not use the failure of a
single candidate as permission to ensemble unqualified candidates.

## What remains open

- The ten exact population ledgers do not capture parent/child relationships or
  native candidate scoring. Run frozen queries against all candidates before
  calling them operationally equivalent.
- The pilot does not identify which of the changing analyzed Programs is
  “correct.” Truth-based recovery and downstream precision/recall decide that.
- One unstable Expat object and one stable MIPS object do not establish a
  universal rate. OpenSSL SH4 and the same-object Qtbase/libiconv/libjpeg/Brotli
  sentinels remain priority strata.
- Ten exact frozen-project repeats are strong boundary-localization evidence,
  not a rare-event guarantee. With zero events in ten independent trials, the
  one-sided 95% upper bound on the event probability is still 25.89%, assuming
  independent, identically distributed Bernoulli trials.
- Analyzer-level ablation is still required. Likely candidates include parallel
  constant propagation, decompiler switch analysis, and calling-convention
  identification. Disabling any analyzer may change bodies, relations, and
  recall, so each ablation needs the frozen native-query gate.
- If frozen-project populations ever drift at the tuple or native-query layer,
  Ghidra ingest ordering becomes the next target. The local implementation uses
  identity-keyed `HashMap`/`HashSet` traversals, so stable outer program order is
  not a complete canonicalization guarantee.

## Added diagnostic support

- [`fid_reproducibility.py`](../../src/fidb_poc/fid_reproducibility.py) profiles
  and compares tuple sets, tuple multisets, full-row multisets, counts, and raw
  containers without collapsing them into one “semantic” flag.
- [`compare_fid_signature_ledgers.py`](../../scripts/compare_fid_signature_ledgers.py)
  exposes the comparator as a CLI.
- [`fid_build_object_set_oracle.py`](../../scripts/fid_build_object_set_oracle.py)
  can export comparison ledgers/raw FIDBF evidence and append diagnostic JVM
  arguments after Ghidra launcher defaults.
- [`fid_population_only_oracle.py`](../../scripts/fid_population_only_oracle.py)
  performs the copied frozen-project experiment without reanalysis.

Focused tests cover malformed ledgers, set-versus-multiset drift, full-row-only
drift, container-only drift, bounded examples, object manifest validation,
safe project copying, tree hashing, and final JVM-argument ordering.

The locally retained run evidence is under
`var/diagnostics/fid-repeatability-pilot-20261003/`; that directory is ignored
runtime state, not a source deliverable. The companion benchmark receipt records
the compact reproducible facts needed to audit this report.
