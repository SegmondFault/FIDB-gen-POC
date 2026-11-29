# BSim production and storage architecture

Status: the fresh sealed-object C10 successor is enabled only behind a guarded
production lifecycle.  Its generated queue remains disarmed until the exact
ten-stratum canary set passes and the digest-bound prearm, exact queue/no-chain
admission, global allocation-generation cap, atomic failure/expiry stop,
success-only drain, and closed runtime/code verification checks all pass on the
same source generation.  Enabling the worker implementation does not arm,
admit or execute a C10 or C53 cell, create a live PostgreSQL BSim database, or
change retention policy.

The current successor input is the reviewed create-only
`bsim/backfill-c10-fresh-v20.intent.toml`.  After explicit human review it
materializes a disarmed plan, the exact manifest, the disarmed queue, its
immutable armed successor queue and the isolated typed-canary queue.  The v20
plan binds the clean source commit that generated it, so every source and
intent commit must precede closed-set generation and no generated member may
be committed afterward.  Any later commit invalidates that authority and
requires a new successor generation rather than an overwrite.  The v20
namespace is deliberately separate: v1-v19 plans, queues, runtimes, receipts
and qualification evidence remain historical and must never be overwritten or
treated as v20 authority.  Its runtime root is
`var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20`, its operator-report root
is `var/fidb-bsim/scheduled-c10-20261015-v20`, its typed service is
`fidb-bsim-typed-canary-v20.service`, and its separate qualification service is
`fidb-bsim-qualification-v20.service`.

V11 was materialized but never qualified or executed.  V12 added the sealed
runtime and typed path, but its inherited catalogue-builder pin did not match
the reviewed implementation; its closed set was therefore preserved without
initializing either ledger.  V13 closed the complete direct-file alias set and
reached its first typed systemd invocation.  On systemd 261, `systemctl show`
omitted the unset `ExecStartPost` complex-array property rather than serializing
an empty value.  The v13 parser required a line for every requested property,
so it failed closed before admission, coordinator initialization, capture or
publication.  Its production coordinator and production root remained absent;
its typed root contains only the five empty service-created mode-0700 bootstrap
directories.  The empty skeleton is reusable bootstrap state, not a typed
result; leave that audited pre-write boundary untouched and preserve the closed
set, unit status and journal as historical failure evidence.  Do not retry,
overwrite, clean up or repair v13 in place.

V14 fixed that serialization boundary: the shared parser normalizes a
wholly absent optional `ExecStartPost` to empty, preserves repeated
`ExecStartPre`, `ExecStart` and `ExecStartPost` records in order, and continues
to reject missing required scalar properties, duplicate scalar properties and
every non-empty post-start command.  Its typed unit then created the isolated
scratch coordinator, admission, allocation and one SQLite job, but the fresh
capture child failed before capture output creation: a truly fresh isolated
process had not yet imported stdlib `sqlite3`, while runtime validation already
required the exact pinned `libsqlite3` mapping.  The scratch ledger atomically
retained one failed job and paused.  No typed result, production
coordinator/root, qualification ledger/root or scheduled report was created.
Preserve the complete v14 closed set, typed root, installed failed unit state
and journal; do not reset, retry, overwrite, clean up or repair v14 in place.

V15 bootstraps only the missing load step.  After both validators have verified
the exact pinned native-library authority and sealed Python import-tree bytes,
a shared helper explicitly imports stdlib `sqlite3`, reads `/proc/self/maps`
and still requires the exact plan-pinned resolved paths for `libpython`,
`libsqlite3` and `libcrypto`.  Import failure, unreadable or deleted maps, or a
missing pinned mapping fails closed.  `libcrypto` is not newly bootstrapped; it
remains loaded through the sealed runtime/hash path and is checked by the same
map invariant.  Its capture driver completed successfully and retained a
passing `capture-result.json` with SHA-256
`dc41606e733646dada718a42f2fdf66040f67be49de5a8fdaa1f3387dcb103d1`.
Independent verification then failed at the first plan-pinned native path,
`/usr/lib/libpython3.14.so.1.0`, because the verifier's external-path allowlist
did not include the native runtime-library authority.  The typed unit exited 1
and the isolated scratch coordinator retained one failed job and paused.  No
typed result, qualification ledger/root, production coordinator/root or report
was created.  Preserve the complete v15 closed set, typed evidence, installed
unit state and journal; do not reset, retry, overwrite, clean up or repair v15
in place.

V16 repairs that independent-verifier boundary for the exact plan-pinned four
native libraries, three host tools and installed byte-identical unit fragment.
It retains per-reference byte/digest checks and the independent authoritative
runtime, tool and systemd-fragment comparisons; it does not admit arbitrary
external files or path prefixes.  Those changed verifier, wrapper and namespace
bytes required a fresh v16 clean-commit materialization and typed canary.  The
application result passed with SHA-256
`9d46fcc68443f62613eee1ff1b7b9b461d1d67cb8f18247abc2207f03eed8891`,
but systemd v261 immediately garbage-collected the successful static unit under
`CollectMode=inactive`.  Its post-run properties therefore lost the literal
`Result=success`, `ExecMainCode=exited`, `ExecMainStatus=0` and invocation tuple,
while the canonical journal exposed no `SERVICE_RESULT`/`EXIT_CODE`/`EXIT_STATUS`.
`JOB_RESULT=done` covers only the start job.  V16 is consequently terminal:
preserve its result and journal, do not retry or qualify it.

V17 retains the verifier repair and adds a plan-pinned create-only
`ExecStopPost` recorder.  Its `terminal-evidence.json` binds the application
result, installed reviewed unit, recorder bytes, invocation ID and literal
systemd exit tuple before garbage collection.  Its typed canary passed, but the
first OpenSSL qualification failed before Ghidra because the direct
qualification wrapper did not pass the worker cgroup-evidence arguments now
required by the sealed capture path.  The qualification ledger retained one
failed job and paused without publishing a qualification or production vector.
V17 is terminal; preserve its closed set, typed and qualification evidence,
ledger and journal without retry, reset or in-place repair.

V18 proved the typed and qualification execution boundaries, then stopped at
prearm because the verifier treated the canonical string `exact_identity` as a
dictionary.  Its production coordinator remains disarmed at generation one,
with no production attempts or workers.  V19 corrected that descriptor check,
passed its typed canary and all ten systemd qualifications, and synced a fresh
production coordinator disarmed at generation one.  Prearm then stopped on a
checker/schema mismatch: it demanded a top-level
`vector_hash_collision_count` in the passing independent-verification v1
receipt, although that schema omits the field and rejects collisions before it
can return pass.  The retained capture and cell-seal relationship still record
zero collisions.  V19 remained disarmed with 2,220 queued jobs and no arm,
admission, worker or production attempt.  V20 preserves both terminal
generations and removes only that nonexistent-field requirement.

V20 preserves the typed receipt boundary and moves the ten exact qualifications
behind a separately pinned systemd unit.  The supervisor passes that service's
validated 32-hex invocation identity into every isolated child.  One fixed
receipt proves the exact qualification cgroup and sandbox for those workers;
all ten capture results embed that binding, and a create-only
`ExecStopPost` recorder durably binds the same invocation, reviewed and
installed unit bytes, plan and literal `success`/`exited`/`0` tuple.  Prearm
requires all ten passing qualification receipts, all ten worker receipts and
that matching terminal receipt.

The v6 qualification is preserved as a failed historical generation: its
fresh-object entrypoint stopped at an obsolete complete-only status check after
recording one bounded explicit omission.  The v7 OpenSSL capture passed
generator, reconciliation, H2 and bundle verification, but its outer wrapper
incorrectly required the emitted signature-XML Program count to equal the
larger imported Program inventory.  The v8 wrapper reconciled imported Programs
into vectorized and clean zero-signature classes, but Readline then demonstrated
that its manifest count was an occurrence count: 43 imported object Programs
canonicalized to 35 exact executable-MD5 identities.  The v9 wrapper derived
that canonical denominator from the separately verified Program mapping while
retaining all 43 occurrence bindings, then qualified nine strata before an
operator-requested pause during GMP H2 verification.  V10 subsequently passed
all ten exact qualification strata without arming production.  The v20
successor keeps that scientific contract while pinning the corrected complete
file-alias closure, guarded production, recovery and multi-worker-drain
implementation.  No earlier receipt or runtime output is reused as v20
qualification.

The sole source authority for this successor is each selected FID cell seal's
exact ordered object inventory and the independently rechecked SHA-256 of every
object.  Retained Ghidra projects are historical, mutable comparison evidence
only: they cannot supply successor inputs, qualify the fresh path, or authorize
production.  The older retained-project capture and bespoke BSim work-ledger
material below is preserved only to reproduce and interpret historical evidence.

## Authoritative C10 successor

The C10 source authority is the ordered object inventory recorded by each
already-selected FID cell seal.  Every object path is resolved beneath its
sealed attempt and rehashed with SHA-256 before planning, staging and import.
Current recipes, source rebuilds, FIDB/FIDBF containers and retained mutable
Ghidra projects are not input authorities.  A retained project may be copied
and exported only to compare semantic output after the fresh capture has been
derived independently.  The production materializer deliberately does not
scan or pin retained project trees: optional comparisons are out-of-band
qualification inputs, explicitly named and hashed in their separate capture
receipts.  This keeps the closed production manifest dependent only on sealed
inputs and avoids making its runtime proportional to mutable project storage.

The production-shaped path is:

```text
reviewed fresh C10 TOML intent
        |
        v
deterministic plan + 2,220-cell manifest + disarmed/armed queue TOMLs
        |
        v
shared FID Coordinator SQLite state machine (BSim sibling resolver/worker)
        |
        v
one leased source cell -> isolated attempt root
        |
        v
rehash exact ordered sealed objects -> create-only staging copy
        |
        v
new Ghidra project -> import/analyze exactly one Program per object
        |
        v
official pinned `bsim generatesigs`
        |
        v
function/error reconciliation + full-vector normalization/collision guard
        |
        v
scratch H2 commit/dump semantic round trip
        |
        v
content-only bundle + separate provenance + independent reopen verification
        |
        v
relationship-complete BSim cell seal -> atomic publication -> ledger complete
```

The coordinator schema, lease fences, bounded attempts, retry backoff, stale
lease recovery, pause/resume and explicit batch admission are shared with FID
production.  The BSim-specific resolver is required because its closed input is
a generated sealed-object manifest rather than a recipe/toolchain build plan.
The BSim-specific worker is required because its validated publication is a
portable signature bundle, provenance receipt and BSim cell seal rather than a
FIDB/FIDBF pair.  Those are the only workload-specific divergences; there is no
shell supervisor; no interactive agent is part of the runtime path.
Generic/local/remote FID entrypoints require a pre-existing durable `fid`
workload identity and refuse BSim ledgers; the BSim sibling requires the
corresponding durable `bsim` identity.

The generated queue contains ten batches in the reviewed source order, one
complete 222-cell library per batch.  It is generated disarmed, uses
`finish_started_batch = true`, disables tail fill and `chain_batches`, and
requires a separate explicit admission for every library.  Scratch canaries
are qualification evidence outside the production coordinator population; a
canary cell remains present in its full production library batch.

The arm receipt is deterministic and content-addressed by the whole transition:
the coordinator path, armed queue, exact disarmed predecessor, generated plan,
manifest, fresh prearm receipt, source and target generations, population and
no-chain policy.  Exact receipt publication is retry-safe.  The coordinator
also rechecks source generation, source queue path and disarmed state inside the
same transaction that installs the armed authority, so concurrent callers
cannot advance the generation twice.  A completed arm may be replayed as an
idempotent inspection after its prearm window expires; it cannot create a new
transition.  The CLI derives `admissions/<arm_id>.json` when no exact receipt
path is supplied.  Recovery disarm likewise requires both immutable queue digests and
presents the verified predecessor contract under the synchronized armed path.
When one worker closes a successful drain, its peers exit cleanly; a different
active admission still fails closed, and a paused or disarmed queue stops new
claims.

Before workers start, the supported resource resolver produces a short-lived,
digest-bound allocation receipt over the generated plan, manifest, exact
library chunk, dispatch policy, qualification evidence and current host facts.
Fresh import adds analysis work that the historical retained-project
concurrency diagnostics did not measure.  The current successor therefore
uses the conservative ten-worker cap.  OpenSSL, GMP, large, unknown and
timeout-sensitive strata may never exceed ten.  A later reviewed policy may
select 28–32 only for a named small/medium stratum after representative
fresh-path concurrency qualification; it may not extrapolate that result to
another stratum or adapt through operator/agent judgment.

Each successful BSim cell seal binds the source-cell seal, ordered object
paths, byte sizes, SHA-256 and Ghidra-compatible executable MD5 values, fresh
Program mapping, analysis/runtime/profile/policy identities, normalized
counts, complete emitted vectors and semantic digests, explicit omissions, H2 evidence, bundle,
provenance, logs, verifier receipt, worker-allocation receipt and publication
state.  MD5 is retained only where Ghidra's native schema requires it; SHA-256
is the independent evidence identity.  Publication follows validation, and no
source or attempt pruning is allowed until this BSim relationship receipt and
all existing FID retention gates pass.

“Complete emitted vectors” means every vector that Ghidra emitted is retained
in full; it does not conceal a generator omission.  The v11 semantic format also
retains each vectorless primary function descriptor as an explicit omission
record.  An asset can be admitted as partial only when every error is exactly
one of those records, scratch H2 preserves the same omitted identity, no hash
conflict exists, the asset has at most one omission, and the omission rate is
at most 100 ppm.  Complete and partial assets have different reconciliation
and catalogue states.

## Historical retained-project design

Everything in this section is historical and non-qualifying for the fresh C10
successor.  Its retained-project commands and measurements may reproduce old
C53 evidence or provide explicitly pinned semantic comparisons, but they do not
satisfy a fresh-import canary, establish a successor worker cap, or authorize a
production transition.  Imperative language below applies only within that
historical evidence path.

### Historical decision (superseded for successor generation)

Capture BSim evidence now, while the analyzed Ghidra projects still exist, but
do not put BSim vectors in the coordinator database or inside the existing FID
databases.

The durable product is an immutable, compressed, content-only bundle of
Ghidra's official BSim signature XML plus its content manifest.  Source-cell
receipts, structured reconciliation and logs are separately addressed
provenance objects.  A Ghidra PostgreSQL BSim database is a derived,
replaceable query index.  An immutable SQLite catalogue binds each bundle to
the exact sealed FID production cell from which it was derived.  Each later
database materialization receives a separate immutable generation sidecar.  H2
is used only for round-trip canaries.

This is intentionally a companion to FID production:

- it does not rewrite or supersede `.fidb`, `.fidbf` or a cell seal;
- it does not make BSim and FID function populations equivalent;
- it does not authorize deletion of a successful attempt by itself; and
- it preserves vectors before deciding which similarities or collisions are
  useful.

The first closed population is the C53 export safeguard receipt: 53 library
releases and 9,750 selected `library@version:route:treatment` cells, bound to a
frozen ledger snapshot and population digest.  A cell, not a library name, is
the capture unit.  Architecture, compiler, optimization, reference form,
analysis policy and Ghidra language can all affect a vector.  Historical,
duplicate or later coordinator rows are not silently added to that population.
The live ledger currently has 9,752 distinct semantic cells, so two old
tier/test cells sit outside C53.  If they are wanted, publish a small
supplemental population authority rather than changing this frozen generation.

## Why the capture precedes retention

BSim signatures cannot be recovered from a packed FID database.  They are
calculated from analyzed Ghidra Programs.  Current successful attempts retain
those Programs under `work/ghidra`, and that tree is commonly much larger than
the published FID artifacts.

The safe ordering is therefore:

```text
reviewed population authority
        |
        v
selected sealed FID cell -----> immutable FIDB/FIDBF evidence
        |
        v
copied frozen analyzed project
        |
        +----> official BSim XML ----> validation ----> sealed CAS bundle
        |                                      |               |
        |                                      |               v
        |                                      |        immutable catalogue
        |                                      v
        +----------------------> relationship-complete FID evidence
                                               |
                                               v
                                  combined retention receipt
                                               |
                                               v
                                      dry-run, then prune `work`

sealed BSim bundles ----> optional immutable PostgreSQL generation
```

The existing retention requirement for relationship-complete FID evidence
remains in force.  BSim XML contains optional BSim callgraph information, not
the native FID relationship model, so a BSim receipt cannot substitute for a
lane-import receipt.

## Capture identity

Every asset must bind all of the following.  A missing value is a quarantine,
not a value to infer later.

1. Source population authority and its digest.
2. Exact cell identity, job ID, final attempt ordinal and cell-seal SHA-256.
3. Pipeline-manifest SHA-256, library/version, route, treatment and reference
   form.
4. Ordered Program inventory: domain path, cryptographic input SHA-256,
   Ghidra's required executable-MD5 compatibility key, LanguageID and
   CompilerSpecID.  MD5 is never accepted as an integrity identifier.
5. Analysis-policy identity and digest.
6. Ghidra build, a full regular-file runtime manifest retained as a CAS object,
   BSim implementation, native decompiler and exporter digests.
7. BSim decompiler signature major/minor, settings and XML layout version.
8. The resolved configuration and weights/IDF bytes and their digests.
9. Callgraph policy and the effective per-function timeout.  The official
   exporter uses Ghidra's 30-second decompiler default and exposes no CLI
   override.
10. Exact bundle, manifest, log and receipt hashes and byte sizes.
11. Semantic-normalizer and structured Program/function-reconciler identities
    and implementation digests.

The profile name alone is not enough.  BSim XML stores raw feature hashes and
term frequencies, while weights affect coefficients, similarity and
significance.  Two databases with the same vector bytes but different weights
are different scoring generations.

Keep three identity layers explicit: extraction (runtime, decompiler signature
settings, analysis and callgraph), scoring (weights/IDF), and database indexing
(backend plus LSH k/L).  Changing k/L can change candidate retrieval and cost
without changing raw vectors or cosine weights; the database-generation
sidecar, not just the portable asset, binds it.

## Admission rubric

The hard gates below apply in order.  A later pass cannot repair an earlier
failure.

| Gate | Pass condition | Failure disposition |
|---|---|---|
| R0 authority | The cell is the selected, completed, sealed occurrence in the reviewed population. | Block as out of scope or ambiguous. |
| R1 source | The analyzed project exists, opens only from an isolated copy, and reconciles to the sealed object/Program inventory. The source tree is unchanged by capture. | Quarantine; never regenerate silently from source. |
| R2 profile | The full Ghidra runtime manifest, analysis, extraction settings, scoring weights, layout, callgraph and effective timeout identities are exact and supported by one declared profile. | Block or create a new profile generation. |
| R3 Programs | Every expected unique Program is accounted for as `vectorized`, `partial-vectorized`, an unadmitted `incomplete-vectorized` result, or an explicit `zero-signature` result. `zero-signature` is valid only when the static eligible count is zero. `partial-vectorized` requires at least one full vector and explicit vectorless primary descriptors for every missing eligible function. `incomplete-vectorized` preserves the exact missing/unexpected function set but always quarantines. Duplicate executable MD5s are detected before export. | Quarantine. The CLI exit status and output-file count are not sufficient. |
| R4 functions | A digest-bound structured reconciler accounts for total, statically eligible, emitted, flagged, skipped and errored functions. Timeout, decompiler-null, zero-feature and other signature-generation failures are errors, not ordinary exclusions. The unreviewed v6 candidate proposes admitting only explicit H2-stable omissions, with zero unexplained errors, at most one omission per asset and at most 100 ppm. | Quarantine every unexplained error or any omission outside the exact bounded policy; retain genuine static-ineligibility reason counts. |
| R5 vectors | Every emitted function has a non-empty full vector. The Ghidra 64-bit vector hash maps to exactly one full-vector SHA-256 in the candidate generation. | Quarantine a hash collision; do not let the backend merge it. |
| R6 Ghidra executable key | Within one profile, Ghidra's executable-MD5 key maps to one input SHA-256 and one canonical Program signature SHA-256. Exact duplicates become provenance aliases. | Quarantine divergent content sharing an MD5. |
| R7 repeatability | Stratified canaries produce the same canonical semantic digest in fresh runs from the same copied frozen project. | Keep the route/profile experimental and characterize the drift. |
| R8 round trip | A scratch H2 database accepts the canary bundle; `dumpsigs` reproduces normalized Program/function/vector/call counts and semantic content. | Block import. |
| R9 packaging | Untouched official XML and its content manifest reopen from the deterministic compressed bundle; separately addressed receipts, reconciliation and logs also reopen, and every declared digest verifies. | Block publication. |
| R10 live import | The target generation has the same profile, is empty/new, imports each canonical executable once, reports zero MD5/vector-hash conflicts, and has a verified index/count receipt. | Reject the generation; never patch it in place. |

### Bulk H2 round-trip qualification

The stock `bsim dumpsigs` command accepts one executable identity per process.
That interface is safe but is not a sensible batch boundary: every invocation
starts another JVM and opens another H2 connection.  Ghidra's public
`BulkSignatures.dumpSigs` API retains its connection when multiple calls use
one `BulkSignatures` instance.  BSimVis independently demonstrates the same
general operating pattern: keep Ghidra/PyGhidra alive for a bounded batch and
put the batch in a crash-isolated outer process.

The opt-in `scripts/bsim_bulk_dumpsigs.py` successor prototype applies that
pattern while retaining Ghidra's public `QueryName`/`ResponseName` and XML-
writing implementation. It must set `QueryName.maxfunc` from each Program's
sealed semantic-summary population: the Ghidra constructor default is 1,000
and silently truncates larger executable dumps. On the
retained OpenSSL canary with 1,088 Programs, the v20 stock path spent
1,696.53 seconds across 1,088 `dumpsigs` processes.  The sealed, isolated
prototype dumped the same set in 1.20 seconds, or 3.42 seconds including its
single JVM startup.
All 1,088 XML files were byte-for-byte identical to the stock output and both
sets normalized to semantic SHA-256
`76147e5382313073ecee52921aba730e0246482dabcc17f7ecc25b73891c03c3`
with 21,711 signatures and one explicit omission.  Reprofiling the prototype
output took another 4.23 seconds.

The v22 typed canary independently exercised a single SQLite Program with
1,450 signatures and exposed that default-limit hazard. Its truncated dump was
rejected by exact semantic comparison. A read-only query against the retained
H2 database with `maxfunc=1450` recovered all 1,450 signatures and reproduced
the original aggregate and per-Program semantic SHA-256 values. V23 therefore
derives the per-Program query limit as the already sealed
`signatures_emitted + functions_omitted` count and rejects invalid bounds
before opening the database.

This result qualifies the optimization concept, not a production authority.
The v20 plan and completed evidence remain bound to their existing capture
driver.  A successor must seal the adapter and its tests, repeat the
byte/semantic equality canary panel, record peak RSS, and only then replace the
per-MD5 subprocess loop.  Attribution for the adapted design and API flow is
retained in the root `NOTICE` and in the adapter source.

The version upgrade is a separate qualification axis.  As checked on
2026-10-23, the latest Ghidra release is 12.2 (tag `Ghidra_12.2_build`, commit
`8ca9077040cc43cd790babcfccf19475622a3e9a`, released 2026-10-22); it bundles
PyGhidra 3.2.0 and requires JDK 25.  The current sealed production baseline is
Ghidra 12.1.2 DEV, PyGhidra 3.1.0 and Java 21.  Do not combine the batching
change with the 12.2 analysis-runtime change in one comparison, because a
Ghidra upgrade can alter analysis and signature evidence.  Qualify batching
against the current sealed runtime first, then qualify the 12.2 release as a
separate profile generation.  Upstream references:

- https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build
- https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/BSim/src/main/java/ghidra/features/bsim/query/ingest/BulkSignatures.java
- https://github.com/MISP/bsimvis/tree/43fcb47ff559c088de1cf683789da53f28e6b02d

There is deliberately no invented coverage percentage in the initial hard
gates.  Record these descriptive measures first:

- `functions_total`;
- `functions_statically_eligible`;
- `signatures_emitted`;
- excluded counts by reason;
- decompiler-null and zero-feature counts;
- `HAS_UNIMPLEMENTED` and `HAS_BADDATA` counts;
- unique full vectors and repeated-vector groups;
- callgraph edge count;
- raw and compressed bytes per emitted function; and
- elapsed and peak-resource measurements per Program and cell.

After a representative pilot, observed distributions may define review bands.
Those bands are operational triage, not proof that a low-coverage library is
incorrect.  Any non-empty eligible Program producing no vector remains an
explicit condition even if a future percentage band would hide it.

### Exact OpenSSL omission finding

The v5 exact-path OpenSSL p95 canary failed closed on
`openssl@3.5.8:linux-mips32-le-gcc:optimization_o0`.  Fresh analysis of 1,110
sealed objects produced one vectorless descriptor: `ctr_update` at `0x10cd8`
in `0915-libdefault-lib-drbg_ctr.o`.  The object SHA-256 is
`85d01305382f4b10d81567f20f706656d489f11e0bf2e95dec96aee84297dcd2`;
Ghidra's compatibility MD5 is `bcfa2f0c47a6e7c0c1d7ddfd92c3d40a`.  The
same pinned decompiler failure reproduced with that Program isolated from both
the fresh project and the original sealed FID-production project, ruling out
cell size, outer worker count and project recreation as explanations for this
case.  Scratch H2 accepted and re-exported the descriptor without converting
it into a vector or losing its identity.

For that asset, the measured denominator is 21,712 statically eligible
functions: 21,711 full signatures plus one explicit omission, about 46.06 ppm.
This motivates human review of the bounded v6 representation; it does not
establish a general failure rate, authorize that policy, or allow an
unexplained missing function.

## Pipeline

### 1. Resolve the closed population

Resolve the immutable artifact list in the existing C53 source-safeguard
receipt.  Verify its authority, receipt, population and frozen-ledger digests
before use.  For the first generation it must reproduce exactly the 53
libraries and 9,750 cells declared by `export/c53-fidbf-v1.toml` and the
safeguard.

Do not rerun a dynamic “newest completed” selection when scheduling.  The live
coordinator contains retries and historical rows and can change after review.

### 2. Inventory before opening Ghidra

For every selected occurrence, record:

- final attempt root and seal/manifest digests;
- retained `.gpr` and `.rep` paths and a project-tree digest;
- selected object paths, SHA-256 values and expected Program domain paths;
- projected storage reclaimed if `work/` later becomes eligible; and
- profile/shard selection or a precise blocker.

This is a read-only planning command.  It produces no lease and starts no JVM.

### 3. Run stratified canaries

Use at least a small, median and p95 project in every compatibility lane, every
distinct reviewed analysis policy, known FID repeatability-tail inputs, and
ELF/PE-COFF/Android format boundaries represented in the selected population.

For each canary:

1. Make a reflink or deep copy of both `.gpr` and `.rep`; never hard-link it.
2. Open the copy exclusively with the pinned Ghidra runtime.
3. Generate to an explicit output directory with official `generatesigs` and
   the resolved profile.
4. Repeat from a fresh copy and process.
5. Validate and compare canonical semantic content separately from raw XML.
6. Import into a new scratch H2 database and dump it back out.
7. Measure full wall time, peak resources, raw/compressed size and Program and
   function counts.

The worker count and outer cell timeout in the reviewed plan stay at zero until
these canaries establish resource envelopes.  This does not disable Ghidra's
fixed 30-second per-function decompiler timeout; that effective value must be
recorded for every result.  A slower default FID path is not introduced.

The first implemented canary is recorded in
`bsim/canary-zlib-x86-64-gcc13-o2-2026-10-08.toml`.  Two source-bound fresh
exports of the same frozen C53 zlib cell produced the same semantic digest.
Both runs reconciled
15/15 Programs and 131/131 statically eligible functions, with 122 unique
vectors, 237 call edges, no function errors and no 64-bit/full-vector hash
conflicts.  One run committed to scratch H2 and dumped all 15 Programs back
with exact normalized semantic identity.  The immutable canary catalogue has
clean integrity and foreign-key checks.

Raw XML and compressed-bundle bytes were not repeatable because the official
XML retains the unique copied-project repository URL.  That is expected at the
container layer and is why R7 compares the versioned semantic projection.  It
also means raw bundle deduplication is opportunistic, not assumed.  This one
ELF x86-64 GCC13 O2 result establishes the implementation path, not production
qualification for all C53 lanes.

### 4. Generate portable evidence

Use the official Ghidra bulk boundary with an explicit output directory.  The
native mixed-width proposal uses `medium_nosize` so 32-bit and 64-bit native
Programs can be compared.  JVM/Dalvik Programs require a separate
`medium_cpool` profile.  Despite sharing that template name, JVM and Dalvik
must use separate compatibility generations because Ghidra rejects their
cross-comparison.

Do not use an implicit generate-and-commit temporary directory because it
removes the portable intermediate.  Capture stdout/stderr even on exit zero.
The official walker can continue after individual exceptions and can omit a
Program with no signature file; therefore acceptance comes from structured
reconciliation, not process status alone.

Before calling the bulk exporter, detect duplicate executable MD5s.  Official
filenames and database records are keyed by MD5, so this compatibility field
cannot be replaced without forking Ghidra.  It is not a security boundary:
bind it to the independently calculated input SHA-256 and Program semantic
SHA-256.  Two Programs with the same MD5 can otherwise target one
`sigs_<md5>` path.  Export each canonical Program safely and preserve all
provenance aliases; quarantine any MD5 mapped to different SHA-256 identities.

### 5. Validate and normalize

Retain the exact XML bytes.  In addition, calculate a versioned semantic digest
over sorted records containing:

- the Ghidra executable-MD5 compatibility key plus cryptographic input and
  semantic identities;
- qualified function name and entry offset;
- function flags;
- the complete sorted `(feature_hash, term_frequency)` vector; and
- sorted call edges when callgraph capture is enabled.

Environment-only repository paths and creation timestamps may be excluded from
the semantic digest, but never removed from the retained raw XML.  The
normalization schema and implementation digest are part of the receipt.

Calculate both Ghidra's 64-bit vector hash and a cryptographic digest of the
full canonical vector.  The 64-bit value is only a backend lookup key.  It is
not sufficient evidence and is unsafe as the sole deduplication key.

### 6. Package and seal

Create a deterministic, content-only `tar.zst` signature bundle containing:

- untouched `sigs_<md5>` XML members;
- resolved BSim configuration and weights;
- a content manifest; and
- exact and semantic digests.

Keep the source-cell receipt, structured reconciliation table, logs and
resource measurements as separately content-addressed provenance objects.  The
receipt binds the original cell seal to the content asset.  This separation is
required for two source cells with an identical raw content-only bundle to
share CAS bytes while retaining both provenance claims.  Semantic equality
alone does not permit deletion of either distinct raw XML representation.

Copy every exact input object into the input CAS (or bind an already verified
durable CAS object) and make `bsim_program.input_sha256` reference that object.
The BSim XML contains vectors, not code; a hash with no durable object location
would make later collision inspection impossible after `work/` is pruned.

Normalize tar member order, uid/gid, mode and timestamps.  Record tar and zstd
implementations in the receipt.  Content-address the compressed bundle by
SHA-256.  Identical objects may share bytes in the object store, while every
source cell retains its own provenance row.

### 7. Publish an immutable catalogue

Build a new SQLite catalogue from validated receipts using
`bsim/catalogue-v1.sql`.  The catalogue is metadata and provenance, not a
vector store.  It records profiles, source cells, assets, Programs, object
locations, explicit omitted-function identities and a final seal.  A partial
Program cannot seal unless its omission rows exactly reconcile to its error
count; complete and zero-signature Programs cannot acquire omission rows.  Once
sealed the catalogue does not accept later database imports.

Mutable discovery, leases, retries and quarantines belong in a separate BSim
backfill work ledger under `var/`.  Do not add BSim task state to the FID
coordinator ledger and never edit either database directly.

The first read-only materialization is bound by
`bsim/materialized-preview-c53-2026-10-08.toml`.  It resolves all 9,750 cells
into 10 compatibility lanes and selects 43 canary cells.  That preview used a
hardware-scaled 32-cell cap: 11 canary chunks plus 459 production chunks.
Exactly one explicitly named chunk may be active and completion never advances
automatically.  A chunk is a containment unit, not a worker count or wall-time
claim.

`bsim/work-ledger-v1.sql`, `src/fidb_poc/bsim_work.py` and
`scripts/bsim_work.py` implement the separate mutable execution boundary.  The
disarmed ledger may execute only an explicitly allowed canary; canaries require
H2 round-trip, while production additionally requires a digest-bound hardware
resolution receipt.  The first runner canary completed five cells, retained
five verified content bundles, pruned only its disposable copied work trees,
left 9,745 jobs planned and did not start a successor chunk.

Worker count is resolved before each chunk through a workload-specific policy
such as `bsim/worker-scaling-v1.toml`.  The resolver chooses the smallest
passing digest-bound benchmark cohort within the declared fraction of peak
throughput, then caps it by live logical CPUs minus host reserve, available
memory, chunk size and a hard ceiling.  It refuses to start when disk, load,
temperature or memory gates fail.  A policy cannot be applied to a different
workload class.  The first 32-cell startup-dominated diagnostic compared 10,
32 and 28 outer workers: all 96
captures passed with identical per-cell semantic digests; elapsed times were
39.75, 38.10 and 36.38 seconds respectively.  Individual cell-time inflated
from 352 aggregate seconds at 10 workers to 1,035 at 32.  Ten workers delivered
91.5 percent of peak throughput and is therefore the small-cell efficiency
knee.  A separate 32-cell, 26-Program libssh2 diagnostic took 119.88, 52.22 and
76.11 seconds at 10, 32 and 28 workers; all 96 captures were semantically exact,
so 32 is the measured choice for that exact medium-cell proxy.

The 32-cell, 1,100-plus-Program OpenSSL diagnostic establishes the opposite
large-cell result.  Ten workers passed 32/32 cells in 3,860.06 seconds.  At 32
workers, only 6/32 passed: every affected PE/COFF cell lost the same two AVX-512
signatures after Ghidra's fixed 30-second per-function decompiler timeout and
failed reconciliation.  The common passing cells retained the same semantic
digests, localizing the rejection to timeout-induced omission rather than a
silent vector substitution.  The 28-worker arm was operator-censored before
any capture receipt and has no interpretation.  The hardware resolver therefore
caps this exact large OpenSSL class at 10 workers.  GMP and unmeasured workload
classes remain unqualified; a production dispatcher must use an exact qualified
class or a conservative reviewed fallback, never infer that 32 is safe from the
medium result.

An outer worker owns one cell; outer workers do not cooperate on a cell.  Each
BSim JVM additionally parallelizes function decompilation within that cell.
The diagnostic used `-XX:ActiveProcessorCount=4`, which exposes an expected
five-thread Ghidra shared pool on this runtime.  Thus 32 outer workers can
create roughly 160 runnable decompiler threads, explaining why outer-worker
count cannot be equated with hardware thread count.

### 8. Materialize query databases later

Exact full-vector grouping and initial collision counts can be computed from
the bundles without a live server.  When interactive approximate search is
needed:

1. create a new PostgreSQL BSim generation for one exact profile and shard;
2. preflight MD5 and vector-hash conflicts from the portable evidence;
3. import each canonical executable once and register duplicate provenance as
   aliases;
4. bulk load with the index absent where supported;
5. rebuild and verify the index;
6. record profile, thresholds, limits, index state and pre/post counts; and
7. atomically advance a separate active-generation alias only after review.

Never merge incompatible profiles or reinterpret an existing generation.
PostgreSQL and its index are disposable because the portable bundles and import
receipt can reconstruct them.

“Collision” is kept deliberately precise.  Equal full vectors from distinct
functions are expected, are counted as exact-vector duplicate groups, and may
share one database vector while every occurrence remains addressable.  A
different full vector with the same Ghidra 64-bit vector hash is a backend-key
collision: it is counted separately and quarantined before import.  SHA-256 of
the complete normalized vector is the deduplication and conflict guard; the
64-bit Ghidra value is never accepted as proof of equality.

The installed `medium_nosize` index configuration is intended for roughly ten
million unique vectors, while the first C53 projection is roughly 41–43 million
emitted vectors before deduplication.  There is no installed stock
`large_nosize` template.  This does **not** force a new extraction or scoring
profile: raw settings and weights are separate from index k/L, so a larger
custom no-size index could preserve vector/scoring identity.  It would still be
a new, unqualified index configuration requiring performance and result tests.

The database canary must compare a qualified larger index with deterministic
sharding.  A possible shard design is a fixed hash partition of canonical
executable MD5s with capacity headroom.  Ghidra's normal GUI/client queries one
database; transparent fan-out, limit/tie handling, filters and result merging
are not implemented.  Cross-shard orchestration is therefore explicitly
blocked and must be qualified before hash sharding can serve global interactive
search.  Lane shards are acceptable only when intentionally restricting the
search space is the declared contract.  Exact collision grouping remains
corpus-wide over the portable bundles regardless of live index layout.

Publish each completed import in a new sidecar built from
`bsim/database-generation-v1.sql`.  The sidecar binds the already sealed
evidence-catalogue SHA-256, exact profile, canonical imports, provenance
aliases, backend/index state and import receipt.  Intermediate states such as
`creating`, `loading`, `index-absent` and `index-building` live only in the
mutable work ledger; an immutable PostgreSQL generation is published only with
its index built.

### 9. Couple to retention only after both harvests exist

A future combined analysis-evidence receipt may state that both:

- BSim evidence is sealed and replicated; and
- relationship-complete FID evidence is imported and verified.

Only then may the existing retention workflow consider `attempt/work`, first
in dry-run mode and then under its reviewed authority.  Packed FIDB/FIDBF,
seals, provenance and canonical BSim bundles remain durable.

## Database placement

### Existing databases left unchanged

- Coordinator SQLite: execution state for FID jobs only.
- Raw lane SQLite v1: immutable FID occurrence evidence only.
- Corpus hash index: versioned FID discrimination overlay only.
- Published export catalogue v1: FIDBF-only and immutable.
- Per-cell `.fidb`/`.fidbf`: original native evidence.

No in-place migration is appropriate for any of them.

### New immutable BSim catalogue

`bsim/catalogue-v1.sql` defines:

- `artifact_object`: CAS identity, encoding and size for signature bundles,
  manifests, receipts and exact input objects;
- `bsim_profile`: runtime/extraction identity, capture-template identity and
  scoring weights (kept distinct from a materialized index's k/L);
- `source_cell`: exact sealed source occurrence;
- `bsim_asset`: validated cell-level bundle and aggregate counts;
- `bsim_asset_provenance`: many source occurrences to one asset;
- `bsim_program`: per-Program input, MD5, semantic digest and counts;
- `catalogue_seal`: aggregate reconciliation and the final append lock.

`bsim/database-generation-v1.sql` separately defines:

- one final `bsim_database_generation` bound to the evidence catalogue;
- exact backend/index configuration and LSH k/L values, separately from raw
  vector and scoring identity;
- `bsim_database_program_member` rows distinguishing canonical imports from
  exact provenance aliases; and
- `database_generation_seal`, which reconciles aggregate counts and freezes
  the sidecar.

Actual vectors remain in official XML bundles and a Ghidra-owned BSim backend.
A future export-catalogue v2 should use generic artifacts and release
components, optionally exposing v1's `fidbf_artifact` shape as a compatibility
view.  Published v1 files are not altered.

### Separate mutable backfill ledger

The supported BSim runner should create a purpose-built ledger under
`var/fidb-bsim/`; it must not add task columns or rows to the FID coordinator.
Its minimum logical tables are:

- `campaign`: reviewed plan, frozen population, implementation and schema
  digests;
- `work_item`: one frozen source cell, profile, current state and final asset;
- `attempt`: fenced lease, worker, copied-project digest, timings, resource
  usage, logs and outcome;
- `blocker`: machine-readable missing-project, identity, profile, export,
  validation, space or recovery reasons; and
- `event`: append-only state transitions and operator actions.

The state machine is
`discovered -> eligible -> generating -> validating -> sealed`, with terminal
`blocked` and `quarantined` outcomes.  Recovery may create a new attempt but
never rewrite a completed receipt.  The ledger is mutable operational state;
only sealed bundles and an atomically published evidence catalogue are release
authority.  All writes go through a supported CLI with preview/status/verify
commands, leases and compare-and-swap transitions—never direct SQL.

The proposed command boundary is deliberately preview-first:

```text
fidb-poc bsim plan       # read-only population/project/capacity inventory
fidb-poc bsim status     # read-only work and blocker summary
fidb-poc bsim canary     # preview unless --execute is explicit
fidb-poc bsim backfill   # preview unless --execute is explicit
fidb-poc bsim verify     # reopen bundles/catalogue; never repairs evidence
fidb-poc bsim import-plan
fidb-poc bsim import     # new DB generation; requires --execute
```

`canary` must refuse while this plan is disarmed, the runtime manifest object is
unmaterialized or either required implementation is missing; a successor
canary authority supplies its own positive outer timeout and explicit execution
switch.  `backfill` and `import` additionally require a positive production
worker count and outer timeout, an idle ledger and a measured free-space
watermark.

### Identity and deduplication rules

| Observation | Storage action |
|---|---|
| Same compressed bundle SHA-256 | Reuse CAS bytes; retain each provenance claim. |
| Same executable MD5, input SHA-256 and profile semantic SHA-256 | Import once; record the other occurrence as an alias. |
| Same executable MD5 but different input or semantic SHA-256 in one profile | Quarantine both from that query generation; MD5 is only Ghidra's compatibility key. |
| Same BSim hash64 and same full-vector SHA-256 | One canonical vector is safe; retain all function occurrences. |
| Same BSim hash64 but different full-vector SHA-256 | Hard collision; quarantine before backend import. |
| Same raw vectors but different weights/configuration | Separate scoring profile and query generation. |

Do not discard function occurrences merely because their vectors are equal.
Occurrence multiplicity, ownership, build provenance and call context are the
inputs to the later collision study.

## Retention matrix

| Material | Disposition after verified capture | Reason |
|---|---|---|
| Canonical BSim bundle, manifest, logs and receipt | Retain and replicate. | Primary portable evidence. |
| Exact profile/configuration/weights | Retain with every generation. | Required to reproduce scoring. |
| Cell seal, FIDB, FIDBF and pipeline evidence | Retain. | Independent FID authority. |
| Exact selected input-object bytes | Copy to/bind in the durable input CAS before pruning and retain under its reviewed policy. | XML contains vectors, not code; later review needs code identity. |
| Analyzed Ghidra Program/project | Retain until both BSim and relationship-complete FID harvests pass; afterwards keep conflict, exemplar and forensic subsets under policy. | Reanalysis can change functions and vectors. |
| Uncompressed XML staging | Delete after bundle reopen and replication. | Rebuildable from canonical bundle. |
| Scratch H2 database | Delete after round-trip receipt. | Canary only. |
| PostgreSQL BSim database/index | Rebuildable; replace only by immutable-generation switch. | Query acceleration, not primary evidence. |
| Build/source scratch in `work/` | Existing retention process only, after combined receipt. | BSim alone is insufficient. |
| Vector hash64-only summaries | Never use as sole retained representation. | Cannot detect conflation or reconstruct search. |

## Initial sizing observation

An exploratory, non-authoritative Expat canary copied an existing frozen
8-Program project and ran the official generator twice with
`medium_nosize`.  The two raw output sets were byte-identical, but both runs
logged two function timeouts and emitted only seven Program files while still
returning exit zero.  That directly motivates R3 and R4.

The source project was about 16.0 MB.  Its seven XML files totaled about
3.11 MB and compressed to about 0.49 MB with zstd level 3 or 0.35 MB with level
19.  This is a useful indication of the storage opportunity, not a production
capacity estimate: it is one small fixture, excluded work-copy overhead, and
failed the zero-error admission gate.

The representative retained LibX11 attempt inspected during design had roughly
533 MiB in `work/ghidra`, 99 MiB in its build tree, 35 MiB in sources and 1.4
MiB in durable artifacts.

A read-only audit of the frozen C53 safeguard found all 9,750 selected cells
structurally retain one `.gpr`, one `.rep` and a Ghidra references tree.  It
counts 1,104,425 analyzed object/Program occurrences, 42,949,603 FID-attempted
functions and 20,536,269 FID-admitted records.  The retained FID analysis spans
about 378.8 serial hours, which is why BSim should harvest those projects rather
than repeat analysis.  Existing selected FIDB/FIDBF outputs occupy about 7.63
GB logical; their byte hashes provide no useful deduplication opportunity.

Those 9,750 `work/ghidra` trees total about 1.934 TB of apparent/logical bytes
(1.759 TiB).  Summed `st_blocks` account for about 1.927 TB, but neither number
is an exclusive-physical reclaim estimate on this compressed, reflinked Btrfs
filesystem: compression can reduce allocation and shared extents can be charged
to multiple trees.  Before promising reclaimed space, the retention preview
must measure exclusive extents with `btrfs filesystem du` or an enabled qgroup.
The scale nevertheless makes the pre-prune harvest urgent.

The small BSim canaries observed about 2.36–2.48 KB of raw XML per vector and
430–437 bytes per vector at zstd level 3, with vector yield between 95.4% and
99.4% of FID-attempted functions.  Extrapolating only for capacity planning
gives roughly 41.0–42.7 million vectors, 97–106 GB raw XML, and 17.6–18.6 GB of
compressed bundle data.  Reserve 25–30 GB for the portable capture until the
stratified pilot replaces this small-sample projection.

The selected input objects add 49.24 GB before content deduplication.  A
conservative combined local budget is therefore about 75–80 GB for BSim
bundles plus exact input objects, still far below the 1.934 TB logical analyzed
project footprint.  This is separate from any PostgreSQL materialization.

The two size points were isolated copies of retained zlib x86-64 GCC O2 (124
non-empty vectors from 130 FID-attempted functions) and SQLite x86-64 GCC 12 O2
(1,628 from 1,638).  They were not throughput canaries: startup-dominated
observations differed from roughly 5 to 115 vectors/second, a naive serial
range of about 103–2,154 hours for C53.  Scheduling requires the proposed
small/median/p95 lane-stratified timings rather than either endpoint.

A PostgreSQL materialization is much less attractive under current disk
pressure: the planning range is 100–180 GB steady, with a 300–400 GB temporary
envelope for build, WAL, index rebuild and backup.  The current Btrfs volume
reports about 552 GB estimated free but only about 282 GB minimum free, and its
duplicated metadata allocation is already about 91% used.  Capturing portable
bundles locally is plausible; building and backing up the whole live index on
this volume is not yet admitted.  Put the live generation on separately
budgeted storage or defer it until exact deduplication and shard canaries reduce
the bound.

## Rollout and stop conditions

1. **Design (current):** review this document, the disarmed TOML plan and the
   catalogue schema.
2. **Inventory:** resolve all selected cells read-only and report retained,
   missing, ambiguous and already-harvested states plus storage totals.
3. **Canary:** execute the stratified sample and the hardware-scaling cohorts;
   publish measured resource, semantic and failure distributions.
4. **Qualification:** lock timeout, worker count, free-space watermark,
   normalization schema, receipt format and recovery behavior.
5. **Capture:** backfill portable assets, largest reclaimable projects first,
   without creating a PostgreSQL corpus.
6. **Verification:** independently reopen all bundles and audit a randomized
   sample plus every exception.
7. **Index:** create a named PostgreSQL generation only when collision/search
   work begins.
8. **Retention:** implement the relationship-complete FID harvest and combined
   receipt before proposing deletion.

Stop and leave the campaign disarmed if a selected project is missing, source
identity does not reconcile, an export has any function error, full-vector
hashing exposes backend conflation, a profile is incompatible, repeat canaries
drift, the round trip changes semantic content, or the measured free-space
watermark cannot cover copied project plus XML plus package staging.

## Reviewed proposal files

- `bsim/backfill-c53-v1.toml`: closed, disarmed capture intent and gates.
- `bsim/catalogue-v1.sql`: immutable metadata/provenance catalogue schema.
- `bsim/database-generation-v1.sql`: immutable live-index generation sidecar.
- `bsim/worker-scaling-v1.toml`: benchmark-bound live hardware worker policy.
- `bsim/worker-scaling-medium-v1.toml`: exact 26-Program libssh2 proxy policy.
- `bsim/worker-scaling-large-openssl-v1.toml`: 1,100-plus-Program OpenSSL
  semantic-safety cap.
- `tests/test_bsim_catalogue_schema.py` and
  `tests/test_bsim_database_generation_schema.py`: focused reconciliation,
  collision/alias and immutability tests.

No BSim production work, live database creation, coordinator mutation or
retention action is authorized by these files.
