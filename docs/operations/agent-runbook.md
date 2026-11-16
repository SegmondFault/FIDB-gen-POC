# Future-agent operating notes

This repository controls expensive, evidence-producing work on the Linux host
`reference-host`. Treat TOML as authority, SQLite as the durable coordinator ledger,
and `artifacts/runs/` as evidence governed by the explicit retention boundary.
A green unit test or resolution
preflight is necessary, but a real end-to-end canary is the execution boundary.

Do not add work to a default execution path without a representative end-to-end
benchmark showing neutral or lower wall time. Extra bounded storage is an
acceptable trade when documented in TOML; continuous tracing, duplicate
backends, and other slower diagnostics remain opt-in experiments.

The operational recovery procedure is
[`operations/RECOVERY_RUNBOOK.md`](../../operations/RECOVERY_RUNBOOK.md). Start every
incident with the read-only queue doctor; do not reconstruct recovery SQL from
memory:

```sh
uv run fidb-poc queue doctor --project-root . \
  --state var/fidb-coordinator/ledger.sqlite3 \
  --include-inactive --services
```

The report contains exact current failure counts and fingerprints, ordered
failed-job digests, live-work and requeue guards, installed worker-unit drift,
recent failed stages and evidence-linked next commands. It performs no queue
transition and starts no build or JVM.

## Authority chain

The execution identity is assembled from separate reviewed layers:

1. `sources/*.toml` pins the upstream release, URL, size, and SHA-256.
2. `recipes/*.toml` binds that source identity to a fixed adapter and retained
   archive names. Recipes are declarative and must never contain shell commands,
   arbitrary flags, or free-form environment variables.
3. `src/fidb_poc/adapters.py` contains the reviewed executable build behavior.
   Add or change an adapter with focused tests and cross-target compilation
   canaries.
4. `toolchains/*.toml`, prepared pack state, and qualification records establish
   compiler provenance. `worker.toml` maps stable route IDs to those qualified
   packs and the correct Ghidra language/compiler pair.
5. Width and treatment TOML select applicable combinations. Materialized plan
   TOML freezes exact cells; queue TOML orders and admits them.

Never repair a runtime mismatch by weakening identity comparison. Correct the
authority that is wrong, regenerate the affected plans, and preserve the old
generation in the ledger.

## Pre-publication history and identity repair

Treat an authorship or host-identity cleanup as a bounded history migration,
not a search-and-replace on the working tree. Before rewriting anything:

1. fetch the upstream remote and identify the exact merge base;
2. use `git cherry` or `git log --cherry-mark` to distinguish upstream work
   from fork-only commits, including upstream commits added after the fork;
3. create a private local backup ref and record the old HEAD and tree hashes;
4. obtain explicit approval for the history rewrite; and
5. restrict the rewrite to the positive fork branch range after the verified
   upstream boundary.

Never relabel commits reachable from the upstream boundary. A later upstream
commit that is absent from the fork remains upstream work even when the two
branches touch similar files. Do not push the private backup ref or
`refs/original/*` created by history-rewrite tooling.

Removing an account or hostname from the current tree is insufficient: older
blobs, commit messages and path names are still publishable. Scrub all three
from every fork-only snapshot, then verify the public branch with current-tree
`git grep`, history path/message inspection and `git log -S`. The final tree
should differ from the private backup only by the reviewed redaction set.

Evidence TOML is content-addressed. Redacting a label inside a benchmark or
canary record therefore changes its SHA-256 even when no measurement changes.
After a scrub, calculate the new evidence digests, update only their explicit
authority pins, and regenerate dependent projections through the supported
commands:

```sh
uv run fidb-poc materialize-batches --project-root . --write
uv run fidb-poc materialize-batches --project-root . --check
uv run fidb-poc auto-batches --project-root . --write
uv run fidb-poc auto-batches --project-root . --check
```

Keep those queues disarmed throughout the repair. Run the complete regression
suite afterward; a successful text scan does not prove authority consistency.

Recipe-qualification evidence has a stronger boundary. Its input digest covers
the reviewed adapters, configuration, worker authority and selected recipes.
Never edit an ignored report's `input_digest` to make old work appear current.
If any covered executable input changed, preserve the report and resume through
`qualify-recipes --restart-stale`; that supported transition archives the old
generation before starting a new one. Check unattended timer commands after
any authority change so a scheduled run cannot wake up only to reject stale
evidence.

After a replacement seal is current, regenerate `materialize-batches` and
`auto-batches` outputs with their owning commands. A bespoke hand-authored
canary or recovery plan may refresh only its exact canonical embedded gate via
the explicit, read-only-first boundary:

```sh
uv run fidb-poc qualification refresh-plans --project-root . \
  --plan plans/<reviewed-manual-plan>.toml --check
uv run fidb-poc qualification refresh-plans --project-root . \
  --plan plans/<reviewed-manual-plan>.toml --write
```

Repeat `--plan` for a reviewed set. The command rejects generated plans and any
unknown, reordered or manually extended gate table, preserves all other plan
bytes, and performs no queue, coordinator or execution transition. Never copy
new digest strings into a plan by hand.

When those regenerated plans are referenced by a reviewed promoted queue, use
the separate read-only-first queue-pin boundary. It validates each plan's exact
resolved queue identity and execution count before changing only existing
`plan_sha256` values:

```sh
uv run fidb-poc queue refresh-plan-pins --project-root . \
  --queue plans/<reviewed-promoted-queue>.toml --check
uv run fidb-poc queue refresh-plan-pins --project-root . \
  --queue plans/<reviewed-promoted-queue>.toml --write
```

Repeat `--queue` for a reviewed set. The command rejects armed queues,
host-dependent automatic performance profiles and paths owned by
`auto-batches`; regenerate those outputs with their owner. It does not open a
coordinator ledger, arm a queue, or change execution state. Never copy a plan
digest into a promoted queue by hand.

## Sources and recipes

Prepared campaigns use the content-addressed cache at
`var/fidb-sources/downloads/`. Queue cells must pass this cache to the native
pipeline. A per-attempt `work/downloads/` directory is scratch, not the source
cache; allowing every cell to fetch upstream creates network dependence and was
the cause of the Readline block-01 failures on 2026-09-03.

Before materialization, require all of the following:

- source status is cached and checksum-verified;
- recipe name, version, URL, and SHA-256 match the source pin;
- the fixed adapter produces every declared static archive;
- target-family and oldest compiler-generation canaries pass; and
- no command or unbounded caller input has entered recipe TOML.

Project-specific accommodations belong in the fixed adapter and its tests. The
current gettext, GMP, and Readline exceptions are documented in
`recipes/README.md`.

The malware-priority overlay has a separate acquisition and recipe-preparation
boundary. Inspect it without starting compute:

```sh
.venv/bin/fidb-poc source acquisition status \
  c-malware-priority-v1 --project-root .
```

The source acquisition derives 23 unique source families from the 25 ordered
subjects, so GCC and ncurses are each downloaded once. A successful pull writes
an ignored TOML receipt under `var/fidb-sources/acquisition/`; the Matrix uses
that receipt plus path/size checks for its frequent status projection. Use the
CLI status command when a fresh full SHA-256 integrity pass is required.

`recipes/preparation/c-malware-priority-v1.toml` records inspected roots,
markers, planned adapters, outputs and blockers. It is deliberately
non-executable. Do not promote a row into `recipes/*.toml` until its fixed
adapter exists and the exact source version and SHA-256 match. A preparation
count in the GUI therefore never means that a library is queueable.

The priority overlay has three independent execution authorities:

- `batches/c-malware-priority-native-v1.toml` binds 21 reviewed source recipes
  to 3,426 applicable full-width cells. It remains blocked until the 249-cell
  compilation authority in `qualification/c-malware-priority-native-v1.toml`
  is deliberately run and sealed.
- `plans/c-malware-priority-runtime-v1.toml` resolves 72 glibc/libgcc/libstdc++
  route-owned archive extractions.
- `plans/c-malware-priority-uclibc-v1.toml` resolves 23 checksum-pinned uClibc
  archive extractions.

Do not convert the four runtime families into native recipes merely to make the
Matrix look uniform. Check the exact non-compute readiness boundary with:

```sh
uv run fidb-poc toolchain runtime status --project-root . --probe
uv run fidb-poc resolve-plan plans/c-malware-priority-runtime-v1.toml \
  --project-root .
uv run fidb-poc resolve-plan plans/c-malware-priority-uclibc-v1.toml \
  --project-root .
uv run fidb-poc qualification status --project-root .
```

All three authorities are deliberately absent from `plans/priority-queue.toml`.
After native qualification, materialise short disarmed chunks, run one
representative full-path canary for native, route-owned runtime and uClibc
archive cells, then admit them explicitly. Never infer permission to start from
source/cache readiness alone.

The first complete native qualification generation on 2026-09-08 retained
242 successful cells and eight diagnostic failures before repair. Five Android
libedit cells lacked BSD `NBBY`; define the target fact as eight bits in the
libedit adapter rather than patching a cached source tree. Two llvm-mingw
OpenCL archives contained `OpenCL.rc.res`; `llvm-readobj` proved these were
relocatable COFF objects, so the archive extractor admits `.res` only for
PE/COFF and still relies on binary-header validation. The eighth cell was
protobuf on its explicitly listed unsupported oldest llvm-mingw route; recipe
applicability must apply `unsupported_routes` as well as OS, architecture and
compiler-family bounds. Do not retry any of these by weakening validation or
editing evidence. Commit the general fix and regression test, then use
`qualify-recipes --restart-stale` so the failed generation is archived and the
new seal binds the complete execution implementation.

`performance/c-malware-priority-native-v1.toml` is the inspectable 3,426-cell
time model and `plans/c-malware-priority-native-v1-queue-policy.toml` supplies
the 00:00–05:30 resource and chaining policy. Generate its host-sealed,
still-disarmed short chunks with explicit paths:

```sh
uv run fidb-poc auto-batches --project-root . \
  --model performance/c-malware-priority-native-v1.toml \
  --source-queue plans/c-malware-priority-native-v1-queue-policy.toml
```

The applicability-aware materializer must report exactly 3,426 executions;
4,662 is the rectangular maximum and would manufacture 1,236 unsupported
recipe/route cells. This native cross-compilation path does not require QEMU.

## Emulator providers and target-built generators

Emulation is a worker capability, not a global host assumption. Inspect or
prepare the provider selected for the current host with:

```sh
uv run fidb-poc emulator status --project-root .
uv run fidb-poc emulator pull --project-root .
uv run fidb-poc emulator status --project-root . --probe
```

`emulators/registry.toml` is reviewed managed authority;
`emulators/local.toml` is an ignored external-install binding. Never place an
emulator path in a recipe, silently select a similarly named PATH executable,
or register host-wide `binfmt_misc` rules as part of a build. Record the exact
provider, version, executable digest, target mapping and sysroot in execution
provenance. A managed provider that does not match the detected host must fail
closed while leaving the control plane usable for remote dispatch.

SCOTCH's `dummysizes` is not an ordinary host generator. It substitutes values
derived from `sizeof` target data structures into `scotch.h`. A native-host
build can therefore produce ABI-invalid headers for a cross target. Compile
the generator with the target compiler and run it with the corresponding QEMU
user-mode executable, normally through `CMAKE_CROSSCOMPILING_EMULATOR`; use a
target sysroot or static link as required. Before expanding the SCOTCH recipe,
qualify every target mapping with a generated-header audit and a complete
library canary. Merely probing `qemu-ARCH --version` qualifies the provider
binary, not this build-system integration.

The exact Clang 15 llvm-mingw libcurl route has a separate known compatibility
exception: its Autoconf IPv6 probe enables code whose `getaddrinfo` declaration
was not detected. The fixed adapter appends `--disable-ipv6` only for
`windows-x86-64-llvm-mingw-clang-15`; do not broaden that exception to newer
routes whose probe succeeds.

## Route resolution lessons

- A Ghidra `LanguageID` ending in `:default` does not imply that
  `CompilerSpecID=default` exists. Android x86 and x86-64 use compiler spec
  `gcc` with the current Ghidra languages.
- Tool output strings are not canonical identities. The reviewed equivalence
  `Intel 80386` ↔ `Intel i386` is accepted only by the artifact validator;
  do not introduce fuzzy substring matching.
- Versioned routes and base routes must resolve through the same canonical
  route loader. The queued toolchain material digest, qualification digest,
  executable paths, target, and Ghidra pair must match runtime resolution.

Run both checks after any source, recipe, toolchain, worker-route, width, or
materialized-plan change:

```sh
uv run fidb-poc queue preflight --project-root . --queue plans/priority-queue.toml
uv run fidb-poc queue resolve-preflight --project-root . \
  --state var/fidb-coordinator/ledger.sqlite3
```

The second command must report every active job passed and zero failure classes.

## Canary boundary

A useful canary reaches source acquisition, extraction, compilation, archive and
object validation, Ghidra import/analysis, FID population, packed FIDB and FIDBF
export, final validation, provenance sealing, and atomic publication. It must use
the production `GHIDRA_HEADLESS` path and JVM limits from
`~/.config/fidb-factory/library-local-worker.env`; a manually launched worker
without that environment is not representative.

The manual seven-cell Protobuf/MIPS production release exposed a cheaper
startup failure before analysis: terminal workers did not inherit the systemd
environment and compiled successfully before discovering that
`GHIDRA_HEADLESS` was unset. The pipeline now recognizes the standard reviewed
Linux installation at `/opt/ghidra/support/analyzeHeadless` when no explicit
path is configured; an explicit environment path still has priority. Queue
workers continue to derive bounded JVM heap and processor settings from their
reviewed performance profile. Prefer the installed worker environment for a
representative canary, but do not spend a full compile merely to discover a
standard local Ghidra installation.

`plans/materialized/canaries/c-android-x86-sqlite-readline.toml` covers both affected libraries,
Android x86 32/64, and NDK r27d/r29 base/versioned identities. Its queue remains
disarmed in Git. The repaired canary completed 8/8 cells on 2026-09-03 in the
isolated ledger `var/fidb-canary/ledger-v2.sqlite3`.

The later campaign-runtime recovery canary is
`plans/materialized/canaries/c-failure-recovery-2026-09-04.toml`; its queue is
disarmed and its isolated ledger is
`var/fidb-canary/failure-recovery-2026-09-04.sqlite3`. It completed 6/6 real
cells on 2026-09-04, covering the six terminal campaign failure classes:

- safe relative archive symlinks for Zstandard;
- preserved archive mtimes for nghttp2's generated Autotools files;
- large OpenSSL native-manifest CSV fields;
- GMP host generators under a Windows cross route;
- bounded Windows build paths for gettext/Wine probes; and
- header-based AMD64 COFF object validation for PCRE2.

The cells took 46.2, 32.7, 518.8, 117.7, 162.3 and 41.0 seconds respectively.
Before any production recovery, the exact active generation also resolved
2,046/2,046 cells across 37 routes and six treatments with zero failures.

The final C10 recovery used the narrower
`plans/materialized/canaries/c-nghttp2-aarch64-gcc13-os-recovery.toml` canary.
The production `nghttp2-1.70.0:linux-aarch64-gcc-13:optimization_os` cell had
three historical Autotools mtime failures and one SQLite heartbeat-contention
failure. The exact isolated canary sealed with preserved archive mtimes; the
production job was then requeued through the guarded transition and sealed on
attempt 5. C10 ended at 2,046 complete, zero failed, zero queued. The queue was
paused and disarmed afterwards. Preserve all five production attempts.

Lease heartbeats now retry only transient SQLite `BUSY`/`LOCKED` contention
inside a bounded window. Do not broaden that retry to non-lock database errors:
those must still fail visibly. A worker process loaded before an extractor or
adapter repair still contains the old Python implementation; recycle it before
using the repaired path, even if tracked files are already correct.

All worker-path coordinator connections use the existing initialized WAL
ledger without running schema DDL or `PRAGMA optimize`. Primary transactions
retry only a contended `BEGIN IMMEDIATE`, before any mutation has executed, for
the reviewed bounded interval. They never replay a transaction after its body
has begun. A `database is locked` result on an otherwise healthy cell is
therefore an infrastructure failure, not evidence that its compiler, recipe or
Ghidra analysis is pathological; preserve and requeue it only through the
guarded recovery transition after the writer contention is removed.

### Protobuf/MIPS object-level recovery

Do not classify every long Protobuf/MIPS cell as pathological. Compile the
exact reviewed cell without Java and retain its content-addressed object set:

```sh
uv run python scripts/prepare_fid_objects.py --project-root . \
  --width-batch batches/c-malware-priority-native-v1.toml \
  --library protobuf@36.1 --route <route-id> --treatment <treatment-id> \
  --output var/diagnostics/<case-id>
```

Then run `scripts/fid_build_object_set_oracle.py` in a bounded process. Its
atomic `fidb-object-analysis-progress.json` receipt identifies the object that
was active at the timeout. Never infer the object from the last LSDA log line:
that logger is deliberately rate-limited and is not a progress protocol.

The retained evidence in
`benchmarks/protobuf-mips-object-recovery-2026-09-11.toml` distinguishes two
classes. Six O0 `0002-parser.cc.o` objects, two GCC 14 O0
`0001-parser.cc.o` objects, two O2 `descriptor.cc.o` objects and one GCC 13
stack-protector `descriptor.cc.o` object
did not converge under the canonical GCC exception analyzer, but completed
under the existing analyzer-disabled fallback. The first runtime canary proved
that raw object SHA-256 is not a stable selector: Protobuf embeds the absolute
staging root in these relocatable objects, so equivalent rebuilds have different
byte digests. The fallback is therefore selected only when the pinned source
SHA-256, exact route, treatment, artifact shape and collision-resolved archive
member name all match an enabled `object_override` in
`performance/fid-build-analysis.toml`. The cell seal records that logical
identity, the observed raw digests, fallback policy and reason. The reference
copy's numeric ordering prefix is removed before matching; any collision prefix
from archive extraction remains part of the logical name. A missing or
ambiguous member name fails closed; do not broaden an override to a route or
whole library.

The three-cell runtime canary sealed the two little-endian cases. The GCC 14
big-endian O0 cell then exposed the distinct compiler-parser member after the
already-known JSON-parser member was bypassed. Its retained application log
identifies `0001-0001-parser.cc.o`; a bounded single-object fallback completed
in 94.940 seconds with 2,390 semantic records. Treat collision-resolved
`0001-parser.cc.o` and `0002-parser.cc.o` as separate identities. A later
production retry demonstrated the same first-member stall for GCC 14
little-endian O0. Its exception-disabled oracle completed in 95.070 seconds
with 1,924 semantic records, so it is governed by its own exact little-endian
override rather than broadening the big-endian exception.

That little-endian GCC 14 O0 retry next reached its distinct 9,835,824-byte
`descriptor.cc.o`. Canonical analysis made no progress for 600 seconds; the
exception-disabled oracle completed in 1,115.217 seconds with 7,590 semantic
records. Its own exact override carries a 1,500-second liveness allowance.
Do not reuse the big-endian descriptor evidence: object identity includes the
route, and the semantic outputs and raw hashes differ.

The same cell subsequently reached its 9,838,828-byte `descriptor.cc.o`.
Canonical analysis stalled, while the exception-analyzer-disabled oracle
completed in 1,139.421 seconds and retained 10,402 semantic records. This is a
valid high-cost object, not disposable failure evidence. Its exact object
override carries a reviewed 1,500-second progress-stall allowance. The active
object receipt transmits that allowance to the watchdog and the cell seal
records it; every other reviewed object retains 600 seconds. Never raise the
queue-wide stall boundary to accommodate this member.

The next retained canary attempt advanced past that descriptor and identified
the 3,102,632-byte `descriptor_database.cc.o`. Canonical analysis made no
object progress for 600 seconds and was cancelled and quarantined by the
watchdog. The existing exception-analyzer-disabled oracle completed in 129.831
seconds with 2,595 semantic records. Its fallback is selected by the same exact
source/route/treatment/shape/member identity and retains the ordinary
600-second stall boundary.

The following retained canary attempt then reached the 4,030,572-byte
`generated_message_reflection.cc.o`. Canonical analysis again made no object
progress for 600 seconds; the watchdog cancelled and quarantined it. The
bounded fallback completed in 329.121 seconds with 4,278 semantic records.
It retains the ordinary 600-second stall boundary.

Later attempts advanced to `message.cc.o` and `message_differencer.cc.o`.
Canonical analysis of each made no progress within its bounded diagnostic
window; their analyzer-disabled single-object oracles completed in 107.772 and
111.602 seconds with 2,610 and 2,590 semantic records respectively. They are
the fourteenth and fifteenth exact exceptions. The little-endian compiler
parser is the sixteenth. The neighboring 1,882,176-byte
`printer.cc.o` completed under canonical analysis in 563.722 seconds. Do not
infer fallback eligibility from file size, archive position or elapsed time:
only the exact reviewed object identity may select the alternative policy.
The little-endian descriptor is the seventeenth exact exception.

The next full-cell canary advanced past that descriptor and stopped at the
distinct 1,729,580-byte `descriptor.pb.cc.o`. Canonical analysis made no object
progress for 600 seconds; the exception-disabled single-object oracle completed
in 58.163 seconds with 1,588 semantic records. This exact source, route,
treatment, shape and logical member is the eighteenth exception and retains the
ordinary 600-second liveness boundary.

The following canary advanced to the 1,594,360-byte `extension_set.cc.o` and
again made no canonical progress for 600 seconds. Its exception-disabled oracle
completed in 50.645 seconds with 1,489 semantic records. It is the nineteenth
exact exception for the same pinned little-endian GCC 14 O0 cell.

The next canary passed both generated-descriptor and extension-set overrides,
then stopped at the distinct 4,028,632-byte
`generated_message_reflection.cc.o`. Canonical analysis made no object progress
for 600 seconds; the exception-disabled oracle completed in 318.365 seconds
with 3,473 semantic records. This little-endian member is the twentieth exact
exception; do not infer its eligibility from the earlier big-endian analogue.

The next fresh-policy canary passed that member and stopped at the distinct
1,813,976-byte `generated_message_tctable_lite.cc.o`. Canonical analysis made
no object progress for 600 seconds; the exception-disabled oracle completed in
53.618 seconds with 1,106 semantic records. It is the twenty-first exact
exception for the pinned little-endian GCC 14 O0 cell.

That canary next reached the 2,379,036-byte `message.cc.o`. Canonical analysis
made no object progress for 600 seconds; its exception-disabled oracle
completed in 93.290 seconds with 2,050 semantic records. It is the twenty-second
exact exception and is independent of the earlier big-endian message rule.

The adjacent 2,564,868-byte `message_differencer.cc.o` was then tested directly
from the retained complete object set. Its bounded canonical oracle did not
complete, while the exception-disabled oracle completed in 108.492 seconds
with 1,928 semantic records. It is the twenty-third exact exception and must be
confirmed in the next full-cell canary.

That canary confirmed both message rules and then reached the 1,881,216-byte
little-endian `printer.cc.o`. Unlike the earlier big-endian printer, canonical
analysis made no object progress for 600 seconds. Its exception-disabled oracle
completed in 65.015 seconds with 1,568 semantic records. It is the twenty-fourth
exact exception; printer behavior must not be generalized across routes.

The next canary advanced to the 2,584,456-byte little-endian
`text_format.cc.o`. Canonical analysis made no object progress for 600 seconds;
the watchdog cancelled it and recycled the worker. The exception-disabled
single-object oracle completed in 107.864 seconds with 1,922 semantic records.
It is the twenty-fifth exact exception for the pinned source, route, treatment
and artifact shape.

The following canary reached the 2,300,988-byte `unparser.cc.o` at position 76.
Canonical analysis made no object progress for 600 seconds; the watchdog
cancelled it and recycled the worker. The exception-disabled single-object
oracle completed in 88.162 seconds with 1,767 semantic records. It is the
twenty-sixth exact exception and leaves only the final ten members to exercise
in the next full-cell gate.

That gate reached the 2,666,300-byte `untyped_message.cc.o` at position 77 and
again made no canonical progress for 600 seconds. Its exception-disabled
single-object oracle completed in 110.985 seconds with 1,758 semantic records.
A bounded canonical oracle for the neighboring 977,364-byte `wire_format.cc.o`
also did not complete in 650 seconds; its fallback completed in 34.158 seconds
with 890 semantic records. They are the twenty-seventh and twenty-eighth exact
exceptions. Parallel isolated canonical controls proved that positions 79–86
all complete in 3–9 seconds; do not broaden the fallback to the remaining tail.

The retained three-cell recovery canary subsequently sealed 3/3 cells with no
failures. Its GCC 14 big-endian O0 cell completed all 86 objects in attempt 7,
applied the seven exact overrides recorded in its cell seal, populated 53,084
FID records and atomically published both FIDB and FIDBF outputs. The measured
Ghidra import/analysis span was 4,626.523 seconds. The canary ledger was then
returned to a paused, disarmed state. Treat this full-cell seal—not the
single-object oracle alone—as the release gate for the production quarantine.

The first concurrent production release then demonstrated that the isolated
600-second object-oracle boundary was not a safe wall-clock deadline under
multi-JVM contention: seven otherwise valid Protobuf/MIPS cells were cancelled
at almost exactly 600 seconds while neighboring routes sealed. Production now
uses a reviewed 2,400-second object-stall boundary and 9,000-second absolute
stage ceiling. Exact-object receipt values are extensions only and can never
shorten the queue-wide boundary. This changes only failure detection latency;
it adds no work to successful cells.

Four optimized MIPS little-endian sets that had been quarantined completed all
86 objects canonically in 300–364 seconds when isolated. Their problem was the
coarse total-stage deadline under contention, not the analyzer policy. For the
diagnostic-enabled Protobuf/MIPS path, the watchdog therefore uses the atomic
object receipt as a liveness signal: advancing cells may exceed the one-hour
stage ceiling, while the reviewed per-object stall boundary (normally 600
seconds) triggers clean cancellation, worker recycle and pathological
quarantine. A receipt may extend that boundary only through an exact
source/route/treatment/artifact/member override, capped by the absolute stage
ceiling. A stage that never produces a receipt retains the original absolute
one-hour ceiling. This keeps ordinary routes and pre-analysis failures bounded
without granting unlimited runtime.

## Queue transitions and recovery

Pause first, disarm second, then verify no leases or active workers before
changing an active generation. Never clear the ledger to make a plan fit.
Synchronizing a corrected generation deactivates superseded jobs but retains
their attempts and events. Preserve all `artifacts/runs/` attempt directories.

Changing only the measured host envelope must not create a replacement plan
generation. With the queue paused and zero live jobs, use
`queue reconfigure-runtime` with the exact synchronization generation and
active-job count reported by `queue status`. The transition permits arming,
worker/JVM profile, retry, schedule, resource and notification changes, but
rejects any queue name, path, ordered batch reference or job-count drift. Its
append-only event records both profiles and the operator reason. A stale
qualification gate still requires a fresh qualification before execution; the
runtime transition does not bless or rewrite plan evidence.

For unchanged identities, use the supported bounded transition:

```sh
uv run fidb-poc queue requeue-failed --project-root . \
  --state var/fidb-coordinator/ledger.sqlite3 --batch BATCH_ID \
  --expected-count N --reason "reviewed reason"
```

Do not requeue jobs after their route or plan identity changes. Synchronize the
new generation instead and record why the inactive historical generation was
superseded. The authority-failure circuit breaker pauses claims after five
terminal failures in one authority class; investigate it rather than repeatedly
resuming.

The guarded transition accepts either no active admission or an admission for
the exact selected batch. It rejects an admission for any other batch. This
permits recovery of a paused partially completed block without clearing its
untouched rows or losing the block boundary. On 2026-09-04, 21 OpenSSL failures
in chunk 001 were requeued this way; 24 sealed completions and 21 untouched jobs
were left unchanged, and the returned job-ID digest was retained in the ledger.

Do not classify every Java `OutOfMemoryError` as heap exhaustion. The 2026-09-04
OpenSSL run had ample host memory and a 4 GiB heap. The Android ARM64/O0 cell
imports 1,129 objects and failed with `unable to create native thread` under
both the former 512 and 1,024 task limits. The isolated one-worker canary at
`plans/c-openssl-tasksmax-2048-2026-09-04-canary-queue.toml` observed 1,103
live tasks and completed all stages in 458.379 seconds under `TasksMax=2048`;
Ghidra analysis took 428.501 seconds and the systemd memory peak observed during
sampling was about 5.43 GiB under the unchanged 8 GiB limit. The reviewed local
and remote worker units therefore use the bounded 2,048-task ceiling. Inspect
`TasksCurrent`, `TasksMax`, `MemoryCurrent`, `MemoryPeak`, host available memory
and the exact exception before changing heap or concurrency.

The 94 GiB production recovery resumed with 14 active service instances, not
all 20 allowed by the queue ceiling. Fourteen times the measured 5.43 GiB
worst-cell peak plus the host baseline remains bounded; twenty simultaneous
worst cells would exceed available physical memory. The exact formerly failing
production job (`android-arm64-ndk-r27d-clang-api21`, `optimization_o0`) then
sealed on attempt 6 under the 2,048-task unit. Treat 20 as the profile's maximum,
not a requirement to start every unit for every library shape; record the
actual active-service count alongside the named profile.

### Dated regression registry

The recovery runbook records every failure repaired during the first top-ten
campaign. Future agents must preserve these boundaries:

- canonical base/versioned route resolution and exact material identity;
- full-generation execution-resolution preflight and the five-failure circuit
  breaker;
- the shared content-addressed source cache rather than per-cell downloads;
- Android x86/x86-64 Ghidra compiler spec `gcc`;
- safe relative Zstandard links and preserved nghttp2 source mtimes;
- bounded OpenSSL manifest CSV fields;
- GMP build-host generators, bounded gettext Windows paths and header-based
  PCRE2 AMD64 COFF validation;
- measured `TasksMax=2048`, fourteen-service worst-shape recovery concurrency,
  and unchanged heap/memory guardrails; and
- post-drain JVM recycle, memory audit and cheap terminal worker parking.

Run the doctor's diagnostic rules and the cited regression canaries before
changing any of these. A passing build for one target is not permission to
remove a cross-target accommodation.

## Time-aware campaign

`plans/c-top10-nonapple-width-v2-queue-policy.toml` is the stable operational
input to `fidb-poc auto-batches`. The generated candidate remains disarmed under
`plans/auto-materialized/`; the reviewed active copy is
`plans/priority-queue.toml`. The current policy creates 23 route/treatment-coherent
chunks, targets about 60 minutes, caps the central estimate at 85 minutes, and
keeps all six treatments for a library/route together.

The normal reviewed window and any local date override come from queue TOML.
`chain_batches=true` admits ordered chunks only while that claim window is
open. When tail fill is enabled, the claim frontier may advance after its
current queue is handed out while earlier cells remain ordered draining tails;
global worker and resource ceilings still apply. `finish_started_batch=true`
lets admitted work finish after the window closes. Manual `queue start-block`
admits exactly one chunk outside the timer.

One-day operational extensions belong in `[[schedule.date_overrides]]` TOML
tables, not in a permanent edit to the normal window. A named local date may
override `start`, `stop_claiming` and `hard_cutoff`; after that date, evaluation
automatically returns to the normal schedule. Keep `hard_cutoff` absent when an
already-started chunk must be allowed to drain.

Regenerate only after reviewing changed authorities:

```sh
uv run fidb-poc auto-batches --project-root . --check
uv run fidb-poc auto-batches --project-root . --write
```

Generation cannot arm, synchronize, or execute work. Arming the active queue is
a separate, small commit. Before leaving a scheduled run unattended, verify the
queue is armed and unpaused, exact resolution passes, resource gates pass, and
all 20 configured worker services are active.

## C80 programme and mandatory cohort gate

The long-range programme is
`campaigns/c80-four-source-n80-v1.toml`. It freezes the published four-source
N80 research ranks 1–276 into 28 disarmed cohorts. Do not confuse these ranks
with the separate screened `sources/c-top30-v1.toml` calibration ranking, and
do not call every research row a C library. The programme may be inspected
with `fidb-poc campaign-programme --project-root .`; that command is read-only.

For every future cohort, follow this order:

1. screen candidate identity and retain exclusion/alias reasons;
2. add and verify exact source pins;
3. author command-free fixed recipes and dependency pins;
4. instantiate the 16-route O2 edge set from
   `qualification/c-cohort-template.toml` as a cohort-specific authority;
5. inspect `fidb-poc qualification status --project-root .`;
6. execute that exact qualification and require its current seal;
7. build the measured time projection and generate a disarmed short-chunk
   queue candidate;
8. verify the embedded seal and exact cell identities;
9. run the full-path compilation/Ghidra/publication canary; and
10. admit/arm separately, then retain terminal evidence and recycle workers.

`fidb-poc auto-batches` and the batch materializer reject unsealed cohort
authorities. A seal unlocks only queue candidate generation. It does not edit
`plans/priority-queue.toml`, synchronize the ledger, start workers or arm the
queue. If evidence is stale, preserve it and use the explicit `--restart-stale`
path; never delete or rewrite it. The complete rationale and rollback boundary
are in `campaigns/README.md` and `qualification/README.md`.

## C11–C20 staging

`coverage/c-top20-width-study.toml` and `sources/c-top20-v1.toml` preserve the
same provisional ranking method through global ranks 11–20. Their ten new
archives are checksum-verified in the local content-addressed cache. The
disarmed projection is `batches/c-11-20-mega-width.toml`: 10 libraries × 37
qualified routes × 6 treatments = 2,220 exact executions.

This projection is intentionally not in `plans/priority-queue.toml`. At the
time it was added, all ten libraries reported `recipe-required`; a source pin
and a qualified toolchain do not constitute a build recipe.

The first authoring passes added fixed recipes for HarfBuzz, FreeType, Expat,
Brotli, libjpeg-turbo, libunistring, bzip2 1.0.8, libtiff, libpng and GLib.
Exact recipe pins match the C20 source authority and project detection was
checked against every cached source tree. This moves the read-only projection
to 10/10 recipe-ready and 2,220 materializable cells, but compilation
qualification is still outstanding and the batch remains disarmed.

The two dependency-bearing recipes require special care:

- GLib pins the upstream release's PCRE2, libffi, zlib and proxy-libintl
  source/WrapDB patch set. Its adapter writes the per-target cross file and
  forces those staged fallbacks; runtime network access is not acceptable.
- libpng uses the declarative secondary-input contract to pin zlib 1.3.1. Its
  adapter builds zlib with the same route and treatment inside each cell; do
  not replace that with a host or sysroot library.

The x86-64 Linux GLib configure canary resolved all four dependencies from the
staged offline cache. Run target-family/oldest-generation compilation canaries
for all ten before materialisation. Never mark the C11–C20 batch ready merely
to make it appear in the scheduler.

The repeatable authority for that gate is `qualification/c11-c20.toml` and the
command is `fidb-poc qualify-recipes qualification/c11-c20.toml`. It is a real
compilation command—never run it as a read-only status check. It uses four
workers, one O2 treatment and 16 target/generation edge routes (160 cells), and
does not invoke Ghidra. A stopped early diagnostic on 2026-09-05 retained four
failed HarfBuzz attempts in this checkout's ignored `qualification/evidence/`;
host PNG discovery was then disabled in the fixed adapter. Those attempts are
diagnostic evidence, not a completed qualification, and the authority has not
been rerun.

## C21–C30 staging

`coverage/c-top30-width-study.toml`, `sources/c-top30-v1.toml`, and
`batches/c-21-30-mega-width.toml` preserve ranks 21–30 as a disarmed 2,220-cell
projection. All ten primary archives are locally checksum-verified. The cache
is ignored local state, so another clone must use `source pull` or the reviewed
`source import` boundary; do not commit archive bytes.

Six recipes are authored but unit-tested only: zlib 1.3.2, libffi, libxml2,
libuv, OpenJPEG and Opus. libidn2, ICU, libgcrypt and GnuTLS are deliberately
recipe-blocked pending pinned dependency graphs or host-tool staging. The batch
must remain outside `plans/priority-queue.toml` until all ten recipes exist and
the same target-family/oldest-generation qualification is run and reviewed.
Never infer qualification from the projection's `materializable_executions`;
that field currently means only source/recipe/toolchain resolution.

The later four-source C80 ranks 21–30 recovery established two narrower build
facts that must remain explicit:

- Windows LLVM-MinGW builds that execute target probes or host tools through
  Wine must set `WINEPATH` to the target runtime directory shipped by the same
  pinned toolchain (for example, `x86_64-w64-mingw32/bin`). This is required by
  stack-protected probes that load `libssp-0.dll`; do not satisfy them from an
  unpinned host-global Wine installation. Restart long-lived worker services
  after changing adapter code, because an already imported Python module will
  continue using the old environment construction.
- The reviewed SH4 GCC 12 `-Os` accommodation for Cairo changes only the
  bundled Pixman dependency to `-O2`. Cairo itself remains at the requested
  `-Os` treatment. Do not broaden that exception to the whole cell or describe
  the sealed result as an O2 Cairo build.

## Rollback

Stop new claims with `queue pause`, commit `armed=false`, synchronize it, and let
or deliberately stop any already leased cells according to the incident. Revert
operator/configuration commits with new `git revert` commits; do not rewrite Git
history or delete ledger rows. Resynchronizing the previous reviewed queue makes
the replacement generation inactive while retaining both generations' evidence.

## Verification discipline

Use focused tests while iterating, then run the complete suite before handoff:

```sh
uv run python -m unittest discover -s tests
```

Report the commit IDs, exact queue counts, schedule and timezone, worker-service
count, preflight totals, canary scope/result, and any retained failed generation.
Do not describe a queue as ready merely because its TOML parses.

## Post-drain retention

Read `docs/operations/retention.md` before changing attempt cleanup. The authority is
`retention/policy.toml`; holds are reviewed in `retention/holds.toml`. Never add
an ad-hoc `rm` to a worker or nightly script.

The order is fixed: terminal queue, content-addressed dry-run, bounded apply if
eligible, then one worker recycle per drain-session ID. Queue completion is the
trigger even when it occurs outside the configured claim window. A deferred
apply must not defer worker recycling: stale Ghidra JVM state was observed
retaining about 38 GiB across 20 idle workers. Recycling releases it without
host-wide cache or swap manipulation. The replacement worker must record the
TOML-controlled secondary RSS/JVM audit before queue synchronisation; do not
replace that cross-process check with `gc.collect()`, which cannot unload an
embedded JVM. A recycled worker with a terminal ledger parks before queue
resolution and wakes on durable pending work; preserve that cheap idle path or
the pool will immediately rebuild the memory it just released.

Successful attempt scratch is ineligible until the queue-to-lane importer has
emitted a valid relationship-complete receipt. The importer is not implemented,
so current successful attempt directories remain whole. Failed retries may be
reduced only through a verified evidence bundle; different failure fingerprints,
holds, symlinks and uncertain ownership remain quarantined.

Machine validation shares this retention engine but uses a bounded
`machine-validation` scope after a measured-complete run. The terminal report
and status must agree; every result, truth map, query-signature export and
composite binary is hashed before worker scratch becomes eligible. Only
TOML-selected direct-child `worker-*` directories may be removed. Never delete
`units/` or `reference-index.sqlite3`: the first C10 implementation reported a
five-signature library-level threshold rather than the requested exhaustive
hash-level confusion analysis, and the retained evidence is required to repair
that analysis without recompilation or another Ghidra run. Failed validation
runs are quarantined, not opportunistically cleaned.

The corrected exact-tuple survival diagnostic is `hash-report.json`, not the
older `report.json`. The latter accepted a whole library after five distinct
matches; that confused the operator's blocks-of-five design with a detection
threshold. Never resurrect that threshold. Run
`fidb-poc machine-validation analyze-hashes --run-id <sealed-full-run>` to
classify complete FID signatures against exact route/treatment references.
`hash-evidence.sqlite3` is the durable source for noisy-hash and low-information
analysis. TP/FP/FN observations are explicit; TN is reconstructed from
`unit_result.query_distinct_signatures * five withheld owners - FP`.

Do not report that diagnostic's FN rate as native FID recall. It compares raw
complete tuples and bypasses Ghidra's candidate scoring, relation weights,
force-specific rules, thresholds and winner selection. The canonical detector
validation is the separately versioned native-FID owner campaign governed by
`validation/fid-matching.toml` and `validation/fid-matching-run.toml`.

The first production dry-run selected 973 actions and 257,415,636,119 apparent
bytes but estimated 1,041.553 seconds, above the 600-second automatic ceiling.
It was therefore not applied. Do not raise that ceiling merely to clear the
backlog; review the exact plan and perform the initial collection manually if
the evidence set is acceptable.

For a paused incident, scope the dry-run to the exact batch rather than
classifying the entire historical staging tree:

```sh
uv run fidb-poc retention plan --scope production --batch <batch-id>
```

Apply only the digest returned by that reviewed plan. This selector is illegal
for other retention scopes and is rebound during apply, so it cannot silently
expand to unrelated attempts. In the Protobuf/MIPS incident, the scoped plan
removed 12,193,801,090 apparent bytes from 27 superseded or requeued attempts,
retained 901,386 bytes of concise evidence bundles, preserved 25 sealed
successes and quarantined 23 genuinely different failures.

If reviewed TOML is already disarmed but stale generated qualification metadata
prevents ordinary synchronization while leases remain, use the narrow recovery
transition rather than editing SQLite:

```sh
uv run fidb-poc queue disarm-for-recovery \
  --campaign-registry operations/campaigns.toml \
  --expected-sync-generation <generation> \
  --expected-active-jobs <count> \
  --expected-live-jobs <count> \
  --reason '<incident reason>'
```

It requires a paused queue, exact generation and counts, exact queue identity
and unchanged ordered batch/job structure. It only clears durable admission
and records `queue.recovery-disarmed`; then use the supported
`requeue-interrupted` transition to preserve attempt evidence. If a stopped
worker set spans the primary block and one or more rolling-frontier tails, use
one exact scope per affected batch instead:

```sh
uv run fidb-poc queue requeue-interrupted-set \
  --scope '<batch-a>=<live-count>' \
  --scope '<batch-b>=<live-count>' \
  --reason '<reviewed operator-stop reason>'
```

The transition fails closed unless the per-batch scopes cover the complete
global live set. It terminalises each interrupted attempt, closes its open
stage spans, fences stale workers and requeues the jobs without deleting
attempt or artifact evidence.

## Protobuf/MIPS LSDA diagnostic storm

Some Protobuf MIPS relocatable objects cause Ghidra's GCC exception analyzer to
emit millions of identical `LSDACallSiteTable` errors. Do not retain the raw
storm as if every line were independent evidence. The
`performance/fid-build-analysis.toml` authority selects a bounded diagnostic
policy for exactly this library/route/artifact shape; its identity and digest
are recorded in the seal. The policy preserves an initial sample and a
sustained sample while passing all unrelated warnings and errors unchanged.

The tempting analyzer-disable policy remains an implemented, disabled
experiment. It is much faster on one pathological `-O0` object, but it changed
repeat-stable hashes on optimized input. Do not enable it to make the tail pass.
Use `scripts/fid_build_policy_oracle.py` for bounded comparisons and review
`benchmarks/protobuf-mips-fid-analysis-2026-09-10.toml`. The rollback is to
disable the scoped diagnostic rule; the canonical analysis policy was never
changed.

When a reviewed set of cells is demonstrably pathological, isolate only those
exact jobs through the supported evidence-preserving transition. The queue must
be paused, disarmed and free of live leases:

```sh
uv run fidb-poc queue quarantine-pathological \
  --batch <batch-id> \
  --job <job-id> \
  --job <job-id> \
  --expected-count <exact-count> \
  --reason '<measured failure and scope>'
```

The transition makes queued jobs terminal-failed, records a durable
`pathological_cell_quarantines` row and preserves all existing attempts and
artifacts. Repeat `--job` for every reviewed identity; the command fails closed
if the set or count changed. After a narrow repair and representative canary,
release exactly the recorded set with:

```sh
uv run fidb-poc queue release-pathological \
  --batch <batch-id> \
  --expected-count <exact-count> \
  --reason '<repair commit and passing canary>'
```

Protobuf 36.1 MIPS `-O0` can expose a cascade of pathological objects: repairing
the first stalled member allows the full cell to reach the next one. When an
adjacent compiler generation has already established the logical tail, run
bounded canonical and fallback object oracles for the exact rebuilt objects
before another full-cell replay. Preserve both outcomes, and select the narrow
fallback only when canonical analysis does not complete inside its reviewed
bound. Do not infer that every same-named object needs the fallback: the GCC 13
`untyped_message.cc.o` oracle completed canonically and remains canonical.
The exact seven-cell recovery canary, tail sweep, final seal digests and rollback
evidence are recorded in
`benchmarks/protobuf-mips-production-tail-recovery-2026-09-13.toml`.
The supported production replay then sealed all seven released cells on attempt
five and completed chunk 038 at 36/36, leaving the generation at 3,426 complete,
zero failed and zero queued. The two big-endian O0 cells remained legitimately
slow—about 212 and 240 minutes end to end—so object progress and the reviewed
stall watchdog, rather than cell throughput alone, are the liveness boundary.
After verification, restore the reviewed schedule policy but leave the drained
production ledger paused and disarmed.

An in-process `TaskMonitor.cancel()` experiment did not interrupt the observed
LSDA analyzer storm, so cooperative cancellation is only the first step. The
production watchdog in the reviewed queue TOML measures
`ghidra-import-analysis` separately, requests `TaskMonitor.cancel()` at its
ceiling, and then enforces the hard boundary by terminating only that worker
process after the short grace period. Before termination it uses a separate
coordinator connection to raise the durable `PathologicalCellError` outcome,
close the open stage attempt and create the automatic quarantine record. It
also leaves `stage-watchdog-timeout.json` beside all partial attempt material.
The user service replaces that one worker and the remainder of the pool keeps
claiming. Do not treat `TaskMonitor.cancel()` alone as reliable, raise the
reviewed ceiling ad hoc, or blanket-disable an analyzer merely to avoid a
timeout.

The current production authority is:

```toml
[watchdog]
enabled = true
cancel_grace_seconds = 30

[[watchdog.stages]]
stage = "ghidra-import-analysis"
ceiling_seconds = 3600
```

Additional stage ceilings use another `[[watchdog.stages]]` row and must name a
typed `CellStage`. Queue loading rejects unknown stages, duplicate stages,
out-of-range durations and an enabled watchdog with no ceilings. Generated
campaign queues inherit this table from their source policy. Changing a live
runtime ceiling still requires the guarded runtime-reconfiguration procedure;
never edit the coordinator database.

## Machine-validation execution

The C10 machine-validation executor is independent of the production build
queue. Its TOML runtime is `validation/machine-validation-runtime.toml`; its
preflight must resolve all 2,220 exact signature inputs and must see the
production queue drained. Start a canary before a full run. A canary qualifies
the full run only when its report pins the current runtime digest, query-copy
policy and reference-index schema.

For the malware-priority validation sequence, use the three reviewed runtime
authorities `validation/machine-validation-malware-priority-001-runtime.toml`
through `003-runtime.toml`. Do not point them at the historical C10 link gate.
Each runtime names its own cohort-specific link-qualification authority and
output root. Run that qualification, then the runtime canary, before admitting
the corresponding full validation. The 21 libraries are frozen as three
seven-library cohorts, each with a seeded three/four split and a full-width
owner in both folds. Cohort 003 remains unmaterializable until Protobuf has
sealed its exact applicable production cells; cohorts 001 and 002 may be
materialized earlier but production-drain safety still prevents them from
executing alongside the build queue.

Pass the cohort authority explicitly, for example:

```sh
uv run fidb-poc machine-validation qualify-links --project-root . \
  --qualification validation/machine-validation-malware-priority-001-link-qualification.toml --execute
uv run fidb-poc machine-validation preflight --project-root . \
  --runtime validation/machine-validation-malware-priority-001-runtime.toml
```

Run the three cohorts independently through link qualification, canary and full
measurement. Only after all three immutable `hash-report.json` files exist,
write their shared confusion matrix through the reviewed authority:

```sh
uv run fidb-poc machine-validation aggregate --project-root . \
  --authority validation/machine-validation-malware-priority-aggregate.toml \
  --write
```

The aggregator fails closed if a report is incomplete, duplicated, missing, or
uses a different decision unit or hash-method digest. Do not sum the visible
percentages: it sums TP/FP/TN/FN counts first and derives the aggregate rates.

Before any **new** source-validation run, execute the separate all-width link
gate in `validation/machine-validation-link-qualification.toml`:

```sh
uv run fidb-poc machine-validation qualify-links --project-root .
uv run fidb-poc machine-validation qualify-links --project-root . --execute
uv run fidb-poc machine-validation qualify-links --project-root . --status
```

The first command is read-only planning, the second performs link/strip/audit
work without Ghidra, and the third re-hashes every retained truth/query output
and verifies the content-addressed seal. Admission is fail-closed. The gate
tests all 222 exact identities in both folds (444 link cells), rather than a
representative architecture sample, because the previous runtime failures were
specific to versioned route lookup and queued-vs-runtime toolchain identity.
Do not replace this with a tiny canary.

Four matching reason-coded failure fingerprints open the circuit before more
width is claimed. Inspect `report.json` beneath the digest directory in
`qualification/evidence/machine-validation-links/`, fix the authority or link
defect, and execute the same qualification again. It resumes around successful
cells and preserves every failed attempt; never delete or edit the report to
force admission. Qualified linked images are hardlinked or copied into the new
run and revalidated there before Ghidra begins, so the gate is normally saved
work rather than additional repeated wall time.

`c10-shared-image-symbolic-v2-full` is the only grandfathered run ID. It already
has a valid 82/222 checkpoint under a pinned runtime and is allowed to resume
without retroactively changing that evidence. Do not add another exception to
make a failed new run start. A new runtime, width, recipe, archive population,
fold assignment, link policy or relevant implementation creates a different
input digest and requires a fresh seal.

### Native-FID owner campaign

Use `machine-validation run-matcher`, not `analyze-hashes`, when the question is
whether Ghidra FID accepts the correct or an incorrect library owner. Its atomic
decision is one link-attributed query function against one of the ten candidate
owners. One function therefore contributes one positive decision and nine
negative decisions. Unresolved truth remains evidence but cannot enter the
confusion matrix.

The CPU and WGPU backends reproduce Ghidra `FidProgramSeeker`; they do not
invent a replacement similarity rule. Qualification requires exact owner
decisions and at most one float32 ULP of score drift. Ghidra remains the oracle.
The receipt `validation/evidence/portable-fid-c10-canary-v1.json` qualified both
backends on a retained case with zero decision mismatches. CPU was faster on
that small case because GPU dispatch dominated, so equivalence is not evidence
that WGPU will win every workload.

The 2026-09-07 `c10-native-fid-methodology-v1` attempt is abandoned evidence,
not a resumable campaign. It materialised native-oracle JSON per case, reached
about 59 GiB after only 70 case summaries, and was stopped without deleting its
evidence. Its replacement is `c10-compact-fid-methodology-v2`. One reusable
`compact-candidate-index.sqlite3` stores the relationship-complete candidate
population and routine cases stream through the selected portable scorer.
Native Ghidra replay is canary-only.

The replacement campaign's four-case canary
must cover both folds, reach 80% truth attribution and have zero oracle
mismatches before the full 444 cases can start. It must also use the requested
backend without fallback. The full campaign uses four workers and refuses
active production jobs, never executes target binaries, never starts a compiler
and never mutates the production queue.

Do not partition matcher cases by their materialized order. Position, fold and
treatment are periodic, so naive round-robin assigned 2.21 million estimated
query functions to one C10 worker and only 0.29 million to another; O0 and the
OpenSSL fold became concentrated on the critical path. The TOML-selected
`largest-query-first-greedy-v1` scheduler reads each sealed fold's
`functions_hashed`, skips only method- and harness-compatible completed cases,
and assigns the largest remaining case to the currently lightest worker. The
2026-09-07 recovery balanced the remaining four loads to 1.135--1.138 million
functions each. Preserve this deterministic policy for future cohorts unless a
measured replacement records an equally inspectable cost model.

Admission rechecks `minimum_available_memory_gib`, `minimum_free_disk_gib` and
the reviewed Ghidra headless executable from the runtime TOML before it creates
a campaign lock. Do not bypass this because a daytime observation looked safe;
the midnight resource state is the one that matters.

The timer is `fidb-fid-matching-campaign.timer`, at 00:00 Europe/Luxembourg.
It intentionally uses `Persistent=false`; otherwise enabling it during the day
could immediately run the missed midnight trigger. A case already admitted may
finish after 05:30. Check `campaign_status` and the four canary reports before
allowing automatic chaining; never hand-create a success receipt.

Canary cases retain oracle replay evidence and selected-backend output. Routine
full cases retain classifications, truth attribution, hash observations and
compact receipts; they deliberately omit both native-oracle JSON and the raw
selected-backend decision stream. Completion writes
`full-hash-evidence.sqlite3` and a compact report consumed by the validation
observatory. Preserve both. Normal GUI reads the compact report; drill-down
reads bounded full/specific/complete populations and affected owners. A future
schema change gets a new sidecar, never an in-place reinterpretation of this
evidence.

Backend authority is `performance/fid-matching.toml`. The Performance page and
`/api/v1/fid-matching-backend` expose detected hardware, requested/effective
mode, canary qualification and fallback state. Changing that TOML invalidates
the backend canary contract; do not describe an auto fallback as a qualified
GPU run.

The first compact C10 index measured 4,013,301,760 bytes, about five minutes to
build and roughly 1.2 GiB indexer RSS on `reference-host`. An earlier implementation
cached every inspected source in Python and climbed past 2.7 GiB; preserve the
digest-grouped build that releases each source after insertion. After workers
exit, cleanup may remove only `worker-scratch/`, legacy
`compact-index-ghidra-user/` and `cases/*/work` beneath the campaign root. The
successful canary recovered about 1.5 GiB of scratch while preserving the index
and sealed evidence.

Routine native-FID cases execute only the `selected` backend from
`validation/fid-matching.toml`—currently `gpu-portable-fid-v1`—and compare it
with the native oracle already required for the measurement. Do not restore
per-case CPU/WGPU dual execution. `qualify-matcher` is the explicit backend
equivalence operation and is the only normal reason to execute both paths.
The independent bulk exact-hash analyser continues to select WGPU through
`performance/hash-analysis.toml`; it also runs both paths only when explicitly
given `--qualify-backend`.

Do not simplify the v3 reference index back to a flat occurrence table. The
first compatibility-aware canary expanded repeated signatures across every
build occurrence: one Android fold remained in SQLite matching for more than
ten minutes and exceeded 4 GiB RSS. The v3 index retains exact-identity
presence plus one owner/signature row. The matcher uses `CROSS JOIN` to force
the small query table to be the outer loop; the same 18,526-function Android
query measured 0.075 seconds after that change. SQLite otherwise chose the
platform corpus as the outer loop and repeatedly scanned the query set.

The control panel polls `/api/v1/machine-validation/run`, not the full compiled
authority endpoint. Keep that lightweight runtime path: compiling the complete
2,220-input view measured roughly 2.2 seconds and is suitable for explicit or
periodic authority refresh, not a five-second progress poll.

The browser-facing `/api/fidb/*` proxy has a separate fail-closed route and
query contract in `control-panel/app/api/fidb/proxy-contract.mjs`. Adding a
coordinator endpoint to `src/fidb_poc/local_api.py` does not automatically
expose it to the remote browser. Update the proxy read/write set, its permitted
query keys and `control-panel/tests/proxy-contract.test.mjs` in the same commit.
The 2026-09-07 omission of `validation-observatory`, both backend status routes
and both backend mode routes caused healthy coordinator requests to appear as
proxy 404s.

Global connection state is determined by `/health` alone. Optional reads settle
independently through `control-panel/app/panel-health.mjs`; their failures keep
the last good panel data and render a panel-local stale warning. Do not restore
a single `Promise.all` failure path that labels the whole coordinator offline
when an observatory, timing, retention or backend projection fails.

The 2026-09-06 coordinator fan/timeout incident was two bugs amplifying one
another. The authority response embedded all 2,271 noisy-hash rows and grew to
14.4 MiB, beyond the API's 8 MiB and browser proxy's 2 MiB bounds. The rejected
initial `Promise.all` left client caches empty, so open tabs recomputed the most
expensive authority projections on every poll. Keep authority's noisy-hash
projection summary-only and fetch the bounded row view from `/noisy-hashes`.
`validation/noisy-hashes.toml` controls the visible row limit; full evidence and
its population digest remain on disk and are not truncated.

Ledger-backed snapshot and timing projections are cached only while the SQLite
main/WAL size and modification identity are unchanged. Do not replace that key
with a time-only cache: queue mutations must invalidate it immediately. Also do
not raise transport limits to conceal an accidental unbounded projection. If
the coordinator is hot while no batch is active, time each derived endpoint,
check response status/size, and distinguish anonymous RSS from Linux file cache
before blaming a JVM or memory leak.

Pause machine validation through its own control, not by restarting the API
service. The parent stops each worker process group (including Ghidra), retains
completed unit results and releases the runner lock. Resume keeps the same run
ID and skips completed units. A failed unit's concise `result.json` moves into
that unit's `attempts/` directory before retry, so repair does not erase the
original evidence. The runtime status also changes a missing or zombie parent
to `interrupted`; never trust a stored PID without checking its command and run
identity.

The 2026-09-07 C10 matcher pass exposed a narrow Ghidra project-reopen race:
analysis completed, but reopening the temporary project for relationship
export sometimes raised `FileNotFoundException` for
`compact-query.rep/idata/~journal.dat`. Use
`ghidra_fid.analyze_and_export_program_signatures`; it deletes and rebuilds the
temporary project once only for that exact missing-journal fingerprint. The
target bytes and analysis policy are unchanged, and the retry count/source are
retained. Unrecognised errors and a second journal failure still fail closed.
Rerun the same matcher campaign after the active parent exits: sealed summaries
are reused, while each prior `failure.json` is archived under `attempts/`
before its case is retried. Never clear the case directory or campaign ledger.

The first full C10 validation exposed a PowerPC/glibc harness edge in GCC 12 and
13 stack-protector routes: forced `-nostdlib` composite links cannot leave the
hidden `__stack_chk_fail_local` unresolved. The linker now retries only that
failure class with a target-compiler-built, zero-sized, never-executed ELF
function stub. Keep the stub outside `--whole-archive`, retain its source/object
beside the fold evidence, and replay the exact failed archive sets when changing
this behavior. Adding all of `libc_nonshared.a` is not equivalent: it pulled in
`atexit.oS` and failed on hidden `__dso_handle`.

The corrected hash analysis is separately admitted by
`validation/machine-validation-hash-schedule.toml`. Its 2026-09-05 afternoon
window is 13:45–18:15 Europe/Luxembourg and its recurring window is
00:00–05:30. Starting inside a window is the only clock gate; a started pass
finishes. It consumes retained JSONL and SQLite evidence and does not invoke
compilers or Ghidra. The checked-in user service and timers are named
`fidb-machine-validation-hash-analysis.service`,
the historical `fidb-machine-validation-hash-analysis-afternoon.timer`, and
`fidb-machine-validation-hash-analysis-nightly.timer`.

C10 must also become generation one of the incremental corpus hash index before
its corrected report is published. `validation/corpus-hash-index.toml` and
`corpus-index-v1.sqlite3` remain the byte-identical historical authority and
sidecar cited by the materialized run. Current-method evidence uses
`validation/corpus-hash-index-v2.toml` and `corpus-index-v2.sqlite3`. The exact
C10 handoff is recorded in `validation/postprocess-authority-transitions.toml`;
the resolver verifies the validation, run, job, source path/digest and target
path/digest before using it, and the report retains the receipt. Future batches
materialize directly against v2. Do not add evolving noise values to an
immutable lane database and do not migrate a published lane or validation
database in place. A schema or method-authority change gets a new authority,
sidecar path and deterministic rebuild from retained evidence. Batch ingestion
is digest-idempotent and owners must be disjoint between cohort generations.

The C10 qualification established `gpu-wgpu-packed-probe-v1` for packed exact
lookup: zero mismatches over 3,025,703 queries and 3.31× the CPU packed-probe
throughput. The reviewed receipt is
`validation/evidence/c10-wgpu-packed-probe-v1.json`. Normal batches select the
backend through `performance/hash-analysis.toml`; `auto` uses WGPU when the
device/runtime and qualification are present and otherwise falls back to CPU.
Do not run both backends on every batch. Dual execution is an explicit
`--qualify-backend` operation after implementation or platform changes.

This backend never compiles, links, starts Ghidra, recovers functions or
generates FID hashes. It receives already-generated packed exact keys. Do not
describe the measured probe speedup as validation, Ghidra or build speedup.
Packed matrices are cached below ignored
`artifacts/hash-discrimination/packed-lookups/<generation-digest>/` and are
rebuildable from the corpus database.

Each newly materialised validation manifest must contain the required
`hash-discrimination` postprocess job and pin the method, corpus and backend
authorities. A full run is terminal only after report and retention complete.
`postprocess-failed` means the expensive build-analysis units are sealed:
recover from retained JSONL/SQLite evidence; do not start a fresh Ghidra run.

Do not interpret C10's 45.66% aggregate FN rate as intrinsic FID recall. Its
references are per-library archive functions but its queries are functions
recovered from five-library linked composites. The large architecture swing
(roughly 17% Linux x86-64 to roughly 90% MIPS32 BE) strongly implicates linker
and function-recovery construct effects. Future reports retain route,
treatment and owner FN strata. Preserve the raw observations and run a bounded
archive-to-executable control before accepting or rejecting the recall result.

The replacement validation harness is
`whole-archive-shared-image-symbolic-v2`. ELF composites are non-executed
shared images linked with `--whole-archive` and `-Bsymbolic`; the former
entry-zero executable and `--unresolved-symbols=ignore-all` combination is
forbidden. Every fold retains `link-audit.json`, and a direct call, jump or
branch to address zero fails the unit before Ghidra analysis. PE/COFF uses its
reviewed DLL link but passes the same post-link audit. Do not weaken this audit
to make a route green.

Ghidra imports shared images at an image base that need not equal linker-map
addresses. Native truth attribution therefore measures a symbol-supported
Ghidra-to-linker bias and records it in `oracle-input.json`; do not hard-code
the x86 observation of `0x100000` for another format or route. A bounded x86
control improved correct-owner full-hash candidate survival from 75.65% to
98.72% and native recall from 71.20% to 94.88% (2,370 TP, 128 FN, one FP,
22,481 TN). The repaired canonical canary also audited x86 ELF, Android
AArch64 ELF and Windows PE/COFF with zero direct-to-zero transfers.

`validation/fid-matching-run.toml` pins the required harness. Campaign status
reports its source-harness preflight, and campaign admission refuses a missing,
stale or failed fold. The old `20260904T152653Z-full` source is intentionally
blocked for native matching; never edit its retained result files to make them
appear current. The replacement source ID is
`c10-shared-image-symbolic-v2-full`. The GUI passes it to the bounded start API;
the equivalent CLI operation is `machine-validation start --mode full --run-id
c10-shared-image-symbolic-v2-full`. Run that source campaign under the current
manifest, then admit native matching against the same immutable run.
Use `scripts/trace_fid_misses.py --rebuild-composite --native-oracle` for
bounded investigations rather than launching the 444-case campaign while a
construction defect is unresolved.

The completed three-arm C10 reference-form experiment supersedes the earlier
archive-only recall interpretation. Read
[`validation/C10_REFERENCE_FORM_FINDING.md`](../../validation/C10_REFERENCE_FORM_FINDING.md)
and verify the tracked receipt at
`validation/evidence/c10-reference-form-comparison-v1.json` before changing
reference generation. With the same 444 queries and decision population,
post-link whole-archive references measured 91.46% recall and 99.04% precision,
versus 66.86% and 96.78% for pre-link archive members. The union added only
0.11 recall points, 92 false positives and 46% matcher wall time over
linked-only.

Do not infer that linked FID signatures contain every archive signature. The
finding is that archive candidates added little marginal accepted evidence for
the C10 post-link queries. The subsequent operator decision is nevertheless to
make archive-plus-linked the routine future population. The reviewed lifecycle
now records that choice, derives linked images from already sealed archives
without recompilation, and keeps archive-only/linked-only as ablations.
`alpha_engine_2` must pass its zero-mismatch cross-check before it supersedes
the measured engine-1 path.

The first full repaired-source attempt exposed three runner faults after 62/222
cells: an objdump `.byte 0` directive was incorrectly classified as a direct
branch to zero, one transient coordinator-ledger read made a worker declare the
cohort ineligible, and a cell exception terminated that worker's entire
round-robin shard. Two SH32 Ghidra analyses also remained in one cell for more
than 2.5 hours because the runner had no cell watchdog. Do not remove the
structural objdump parser, bounded evidence-resolution retry, continue-after-
failure policy, or parent worker supervisor. Their authority is
`validation/machine-validation-runtime.toml`. Worker progress is durable under
`workers/<pid>.json`; timeouts and restart exhaustion are reason-coded unit
failures, and failed attempts are archived before an explicit retry. Recycle
the whole process group on timeout so the embedded JVM and every descendant are
released. Never clear the run ledger or completed unit results to recover a
shard.

The resumed attempt exposed a second parser boundary and a throughput problem.
ARM `bic` is a bit-clear instruction, not a branch; the direct-to-zero audit
must use the explicit branch families in `_is_control_flow_mnemonic`, never a
generic `b*` expression. Static round-robin shards let two pathological SH32
cells occupy half of the four-worker pool for 30 minutes. Validation now stages
native link/strip work with the TOML preparation limits, checkpoints each fold,
orders historically expensive routes first and lets every long-lived Ghidra
worker claim from one atomic queue. On worker death, release only claims owned
by that PID. Do not restore static shards or repeat a completed fold.

Failed validation cells do not become pending merely because the run resumes.
While the run is stopped, use `machine-validation requeue-failed --positions
<comma-separated positions>`; it archives every named result and writes an
immutable receipt below `requeues/`. The 2026-09-06 repair requeued positions
19, 22, 23, 26, 27, 30, 31, 34, 35, 63, 70, 120 and 121. The first nine were
the ARM `bic` audit error; the last four were interrupted by the operator pause.

The 2026-09-07 overnight resume reached 218/222 units. Positions 114, 120, 121
and 126 all stopped at the 1,800-second supervisor bound. This was not ordinary
slow SH32 analysis: each affected Ghidra worker emitted roughly 0.9--1.0 GiB of
repeating `ClearFlowAndRepairCmd` overlap messages, while the 14 successful
SH32 units completed in about 156--389 seconds. Do not raise the general cell
timeout for this signature. The first attempted fallback disabled the
`Non-Returning Functions - Discovered` -> `Repair Flow Damage` sub-option, but
a live `kill -3` JVM dump proved that the continuing loop was instead
`CallFixupAnalyzer -> ClearFlowAndRepairCmd -> MultEntSubModel`. The discovered
non-return analyzer also has an unconditional repair route outside that
sub-option. The replacement recovery policy therefore disables both
`Call-Fixup Installer` and `Non-Returning Functions - Discovered` only after a
retained SuperH timeout, and records that policy identity in every recovered
fold and report. A bounded oracle on position 126's retained fold-A image then
completed in about 107 seconds with zero `ClearFlowAndRepairCmd` messages. The
explicit requeue receipt is the boundary for a fresh
bounded automatic timeout allowance; older archived failures remain intact but
no longer spend the new allowance.

The 2026-09-07 linked-reference retrofit initially repeated this exact mistake:
it read the repaired source-validation result but did not propagate its recorded
query analysis policy into executable-shaped FID reference construction.
Position 120 then spent more than 30 minutes in Ghidra while comparable tasks
finished in roughly two minutes.  The source ledger identifies four affected
SuperH positions (114, 120, 121 and 126).  Linked-reference planning now maps
that retained recovery evidence to the distinct
`ghidra-fid-safe-superh-clear-flow-repair-analyzers-disabled-after-timeout-v1`
policy and makes it part of those tasks' identities.  Do not infer recovery
from elapsed time alone or apply it architecture-wide.  The separately
versioned `validation/linked-reference-supervisor.toml` bounds an individual
task, records a failure receipt, recycles only its long-lived JVM worker, and
replays the same digest-idempotent shard.  Completed task seals remain valid;
in-progress attempts and timeout evidence remain on disk.  Worker count is an
operational field in that supervisor authority: the first four-worker pass
measured only 0.61--0.78 CPU cores and 1.9--2.9 GiB RSS per worker on
`reference-host`, so the checked-in host profile uses six without changing any task
or generation identity.

Ghidra analyzer child options do not exist in a freshly loaded program's raw
analysis-options tree until `AutoAnalysisManager.initializeOptions()` has run,
and option mutation outside a program transaction raises
`NoTransactionException`. The first recovery retry therefore failed closed in
about three seconds per cell rather than applying an unverified policy. Use
`_set_registered_analysis_boolean_option` for future analyzer-specific boolean
policies: it initializes registration through `pyghidra.analysis_properties`,
checks both the analyzer and child option, and owns the required transaction.
Do not replace it with direct `program.getOptions(...)` mutation. Preserve the
failed results and explicit requeue receipt; they distinguish recovery-code
failure from the original analysis-loop timeout.

After the repaired source reached 222/222, the post-processor sealed its new
hash evidence but correctly rejected admission into `corpus-index-v1.sqlite3`:
that sidecar already contained the same ten owners under method digest
`ec9fcc...`, while the current run records `72047a...`. Do not force repeated
owners into an existing generation and do not replace v1 in place.
`corpus-hash-index.toml` is therefore frozen at v1 and
`corpus-hash-index-v2.toml` publishes the current sidecar. Corpus admission now
checks the first batch's method ID and digest before hashing the new evidence
database or constructing deltas; any future method drift requires another
explicitly versioned sidecar. If an already-materialized postprocess must use
that new sidecar, add one exact digest-bound entry to
`postprocess-authority-transitions.toml`; never edit its source manifest or the
authority that manifest cites.

Older runner code converted any post-processing exception into
`failed_work_units = 1`, even when all 222 source-cell results were complete.
That made the documented recovery command reject its own `postprocess-failed`
state. Source-cell counts and downstream job state are now separate. A resume
of `postprocess-failed` recounts immutable unit results, requires a sealed full
run with zero failed cells, and then reruns aggregation, hash analysis, corpus
admission and retention without rebuilding any cell. Do not edit status JSON by
hand to recover this condition.

The next staged preparation pass exposed 24 deterministic failures before any
new JVM started: fold B contains GMP, whose Android ARM32 and i686 archives use
non-PIC assembly. All six treatments failed on both 32-bit Android routes for
NDK r27d and r29. Do not report this as a random 24/128 validation failure rate.
The canonical linker remains strict first and permits `-z notext` only after a
recognised Android 32-bit `R_ARM_ABS32` or `R_386_32` diagnostic. Each fallback
is explicit in `link-audit.json`; direct control flow to address zero still
fails the cell. Real-link probes for both architectures passed that audit.
When the current baseline is sealed, extend the next canary generation to put
fold B through both Android 32-bit architectures. Changing the runtime TOML
mid-run would invalidate existing prepared-fold authority, so do not do it to
the checkpointed C10 campaign.

For an ordered systemd chain, use `machine-validation resume --foreground`.
Detached `resume` is for an interactive operator and must not be followed
immediately by a dependent matcher command. Foreground resume returns failure
unless the source run reaches `measured-complete` or already has an
evidence-checked terminal completion, allowing systemd to suppress later
`ExecStart` stages safely.

A durable chain may be restarted after source validation, hash postprocessing
and retention are already complete. `resume --foreground` treats that state as
an idempotent success only after checking 222/222 source cells, zero failures,
the complete postprocess-stage ledger, a matching measured hash report and a
complete retention receipt. Missing or inconsistent terminal evidence still
fails closed; do not special-case it in the systemd unit.

Matcher `.campaign.lock` is a persistent owner record protected by `flock`, not
an existence sentinel. SIGTERM, a crash or a reboot releases the kernel lock
automatically even though the inspectable pathname remains. Never delete that
file merely because it exists, and never restore `O_EXCL` locking: test lock
ownership by acquiring the advisory lock.

Matcher retries are also evidence-preserving. If an unsealed case has a
`failure.json`, the next worker archives it as the next ordered
`attempts/attempt-NNN-failure.json` before beginning work. Do not clear case
directories to resume a campaign. Aggregation uses a compatible sealed summary
when one exists, but the attempt trail remains available for interruption and
failure diagnosis.

The first corpus-admission attempt on 2026-09-05 exposed a scale-only SQLite
failure: `delta_rollup` joined every signature to an unindexed six-text-field
`delta_owner` table. SQLite chose `SCAN delta_owner LEFT-JOIN`; the attempt was
stopped after 5 h 43 m and about 60 TB of logical cached reads. The sealed
`hash-evidence.sqlite3` remained valid and the uncommitted partial index was
quarantined. The supported implementation now normalises query and owner rows
to `signature_id`, stores them in `WITHOUT ROWID` temporary tables with primary
keys, and joins the roll-up by that integer. Never remove
`test_delta_rollup_uses_signature_id_primary_key_lookup`; correctness-only tiny
fixtures did not reveal the original quadratic plan. After an interrupted
admission, stop the service, verify that no process owns the files, quarantine
the exact `.partial` plus journal, and clear or quarantine the stale
`.hash-analysis.lock` before retrying. Never remove the sealed source evidence.

Do not rerun the 41 GiB C10 composite/Ghidra workload to correct the old
five-match methodology. The sealed run already retains all 444
`query-signatures.jsonl` fold exports. `analyze-hashes` uses the lightweight
hash-analysis resolver: it verifies the 2,220 exact signature inputs and their
reference-index digest, but deliberately does not verify static archives,
inspect compiler executables, require a drained production queue, or launch a
JVM. Its `unit-local-reference-v1` engine loads one route/treatment's ten-owner
reference set once and reuses it for both folds; restoring per-fold scans of
the 3.3-million-row `reference_identity` table is a performance regression.
Keep observation writes bounded, retain the engine name and stage timings in
`hash-report.json`, and use a fresh canary only when changing the expensive
composite/Ghidra contract itself.

Validation composites are not durable scientific evidence. Future builds must
seal `fidb-program-signature-evidence/v1` exports containing full/specific hash
tuples and deduplicated parent/child full-hash relationships. Each fold result
binds that JSONL by SHA-256 and byte count. Only then may the retention collector
delete `query.*` and `truth.*`; it retains truth maps, signature exports,
provenance, reports and hash-evidence databases. The first C10 run predates this
relationship contract, so its composites must remain until a backfill is
sealed. Never bypass that guard by adding composite names to a generic scratch
glob.

The classifier is cohort-generic. Do not restore the original `len(cohort) ==
10` acquisition gate: any frozen run must instead contain two non-empty,
duplicate-free, disjoint folds. The canonical method authority is
`validation/machine-validation-hash-method.toml`; its SHA-256 participates in
the source-evidence digest and is stored in the evidence database and report.
A formula, identity, denominator or safety change requires a new method ID,
not an in-place reinterpretation of historical rows.

Ghidra exposes a full hash and a specific hash, while exact FID matching here
uses both plus the additional-size and code-size fields. The evidence compiler
therefore materialises three views: full-only, specific-only and complete
tuple. Treat the first two as counterfactual ambiguity measurements. They do
not redefine TP/FP/TN/FN, and a component shared by several owners is not by
itself an actual false positive. Preserve the `hash_signature_owner`,
`hash_type_summary`, `hash_component_distribution`, `hash_component_noise`,
`hash_component_owner` and `hash_component_library` tables when extending the
analysis.

`src/fidb_poc/validation_observatory.py` and the read-only
`/api/v1/validation-observatory` endpoint are the bounded GUI projection.
Normal refresh reads compact JSON reports only; it must not open every large
evidence database. The all-runs response omits row-level lists, while one
selected immutable run carries its prevalence tail, ambiguous hashes, owners
and per-library burden. The Hash discrimination page deliberately puts that
measured output above future HDI fitting controls. Keep report, source-evidence
and method digests visible so a graph can always be traced to its authority.

# Source acquisition authority

The complete four-source N80 research frontier uses the staged source
acquisition process documented in `sources/README.md`. Do not write an ad-hoc
download loop or infer a source URL from a candidate name. Use `source
acquisition refresh`, inspect/freeze `resolve`, check `status`, and only then
run `pull`. The tracked lock is scientific input authority; the ignored
per-lock TOML acquisition registry is host evidence. A cached candidate is
still not screened, recipe-ready, qualified or admitted.

Do not remove the source-preference or URL-rewrite evidence from the lock.
Homebrew's Maven input is a binary distribution, while GNU/Savannah mirror
redirectors and Apache `closer.lua` are unreliable for generic acquisition
clients. The acquisition TOML selects Debian source for Maven and maps only
those known dynamic endpoints to stable direct archive endpoints. GNU payloads
use the kernel.org GNU mirror after both the redirector and GNU primary host
failed from `reference-host`; the registry SHA-256 remains authoritative. The lock
and receipt retain both URLs and the rewrite identity.

`opengl` is deliberately unresolved because it names a virtual API rather
than a unique source tree. Resolving it requires an explicit candidate-screen
decision about the implementation; silently substituting Mesa changes the
experimental population.

# Integrated cohort validation

Read `validation/cohort-lifecycle.toml` and `validation/cohorts.toml` before
preparing or admitting a future cohort. A scientific cohort is not a scheduler
block. Its subjects, exact width, seed, five/five folds and report identity
remain fixed even when several short execution windows are needed. Never
reroll a split to resume work.

The primary machine-validation matrix remains the
present-fold-versus-withheld-fold experiment. The cumulative admitted-corpus
comparison is a separate incremental hash-discrimination output; it must not
alter the primary TP/FP/TN/FN denominator or truth labels. Full-corpus
revalidation occurs only at reviewed milestones or when an explicit policy
change requires it.

Future composite results use `fidb-integrated-query-evidence/v1`. One
relationship-complete `query-signatures.jsonl` is sealed with the roles
`exact-signatures` and `fid-relationship-evidence`, its schema and analysis
policy, byte count and SHA-256. The routine matcher must fail closed if that
seal is absent or inconsistent. Do not restore implicit Ghidra backfill for a
future integrated cohort. C10 is a named legacy retrofit and is the only
historical path allowed to use its explicit digest-bound recovery route.

C11–20 and C21–30 are already bound to exact source packs, width batches and
seeds, but remain disarmed until their width seals exist. The 21-library
malware-priority campaign uses three independently seeded validation
authorities of 10, 9 and 2 libraries. This avoids an invalid final singleton;
never merge the two partial cohorts after evidence has been emitted. Later C80
cohorts are structural projections until candidate screening freezes exact
identities.

Validation eligibility is applicability-aware. The global width authority
still defines and bounds the 222 route/treatment identities, while active
resolved campaign jobs state which identities were materially planned for each
library. Historical sealed evidence is unioned in so deactivated old job rows
do not erase valid inputs. A generated work unit records the exact owners
present in each frozen fold and is executable only when both owner lists are
non-empty. Preserve one-fold-only identities in the status as unmeasurable;
never invent unsupported jobs to make the folds rectangular.
Explicit recipe-unsupported blocked jobs are not applicable inputs. When an
exact identity has no active completion but several preserved historical
completions, validation selects the uniquely newest completed seal by ledger
timestamp, records that selected evidence in the run, and fails closed on a
timestamp tie. Never delete older completed attempts to remove the ambiguity.
Recipe and qualification preparation may proceed one cohort ahead; no more
than one completed unvalidated width cohort may be admitted. A validation
failure pauses the next cohort. Require terminal validation,
hash-discrimination and retention evidence before manual corpus admission.
Automatic corpus admission remains disabled until reviewed threshold TOML is
added.

Retention may remove composite binaries only after the integrated evidence
seal and all ledger references verify. Preserve the fold assignment, truth
map, query-evidence seal, reports, observation database, hash-discrimination
output, admission decision and timing receipt. The expected 888-to-444 Ghidra
analysis reduction is a projection until replaced by terminal evidence from a
future integrated cohort.

# FID population engine identities

Never reinterpret the sealed C10 archive/linked results as output from the
optimized matcher. `alpha_engine_1` is the original implementation: each
component index is scored independently and the per-index winners are merged.
`alpha_engine_2` uses the same scorer and immutable indexes but feeds them
through one bounded scoring stream and interns only exact duplicate score
inputs. It records the contributing reference components on a winning match.

Use `validation/fid-matching-alpha-engine-2-run.toml` for the bounded
cross-check. Its canary must demonstrate identical owner decisions, confusion
matrices and per-hash observations before a future cohort selects engine 2.
Do not make a cached or partial C10 comparison into performance evidence, and
do not remove engine 1 while any sealed authority or export names it.
Engine 2 is the code default for new unpinned calls; reproducible campaign work
must still name its engine in TOML.

Linked-reference generation has its own capacity authority at
`performance/linked-reference.toml`. The v2 production supervisor resolves it
once before workers start and freezes the result into run status. On the
94-GiB-visible 16-core/32-thread host, eight workers are the current automatic
capacity result; the historical v1 six-worker supervisor remains available at
`validation/linked-reference-supervisor.toml` for exact reproduction. Never
raise the pool solely because free RAM exists: the profile must also satisfy
JVM processor demand, host reserve and available-memory bounds. Twelve workers
remain manual/experimental until representative throughput, peak RSS,
thermals and failures are recorded.

# C10 FIDBF recovery and export

The original OpenSSL width run retained aggregate hash evidence but not the 174
individual non-Android `.fidbf` files. Do not reinterpret the validation
ledger's 2,220 identities as 2,220 exportable files. The recovery authority is
`batches/c-openssl-fidbf-recovery.toml`, materialized as exactly 29 historical
routes × six treatments in
`plans/materialized/c-openssl-fidbf-recovery.toml`. Before execution, sync it
to an isolated state and require the resolution preflight to report 174/174,
29 routes and six treatments. It must not contain Android routes or any library
other than OpenSSL. Preserve the existing main-ledger completed jobs; queue
synchronization deactivates historical rows but must never delete them.

The portable direct-use release is governed by
`export/c10-fidbf-v1.toml`. `fidb-poc export preview` is the authoritative
completeness check. It groups retries by exact
`library@version:route:treatment`, selects the newest completed seal, and
requires 2,220 unique identities. Do not bypass the 2,220 gate or package the
current 2,046 files as a complete C10 release.

After the queue drains, run `fidb-poc export safeguard`. It requires an idle
ledger, verifies every raw FIDBF against its sealed digest, snapshots the
coordinator ledger, and records the exact artifact and seal set in a source
receipt. The retention authority preserves those attempt directories until a
future lane import. Never prune them as part of packaging. A missing or stale
safeguard must keep the export build disabled in both the CLI and GUI.

`fidb-poc export build` verifies all FIDBF ledger hashes, generates the compact
catalogue, snapshots the hash-quality SQLite sidecar, includes the named C10
validation report and lane registry, writes member checksums, tests the zstd
archive and reopens its exact member set. The GUI invokes the same functions;
it is not a second export implementation. The package contains archive/object
derived raw FIDBFs. Linked-reference validation is included as a report, not as
another FIDBF population. Future admitted lane-pack exports remain a separate
publication phase.

# BSim evidence capture

The current C10 implementation candidate is the fresh sealed-object successor,
not the retained-project-only path below.  Its reviewed create-only input is
`bsim/backfill-c10-fresh-v20.intent.toml`.  Intent is immutable review input, not
execution state.  The deterministic materializer accepts only the explicit
`user-approved-awaiting-gates` state and must reproduce the six-file v20
closed set: the reviewed intent, generated plan, 2,220-cell manifest, disarmed
`fidb-queue/v1` authority, immutable armed successor queue and isolated armed
one-cell typed-canary queue.  The production queues have
exactly ten 222-cell batches in this order: OpenSSL, SQLite, XZ, Zstandard,
PCRE2, LZ4, Gettext, nghttp2, Readline and GMP.  Canaries are scratch
qualifications and do not remove their cells from those production batches.

The checked-in v20 intent is only a seed until its runtime fields have been
refreshed from a reviewed clean commit.  First commit the reviewed executor,
units, host-probe, materializer and seed-intent bytes.  The whole `src/` tree
and every explicit execution-authority path must then be clean, normally
tracked, and byte-identical to `HEAD`; ignored or untracked manifest inputs, Git
`assume-unchanged`/`skip-worktree` flags, and `scripts.py` or
`scripts/__init__.py` package anchors are rejected.  Before materializing the
runtime CAS objects or generating the closed set, exercise the checked-in
qualification boundary once in a uniquely named transient user service.  This
is an opt-in host integration audit and requires separate operator authorization;
ordinary tests never start it.  It derives every path from one fresh
32-lowercase-hex token below
`var/fidb-bsim/preseal-v20-qualification/`, refuses every canonical v17, v19,
v20,
scheduled-report and production path, and never opens a coordinator or
qualification ledger.  First inspect its exact shell-free `systemd-run` argv,
then run it once and verify its create-only receipts after `--wait --collect`
has garbage-collected the unit:

```sh
probe_token=$(/usr/bin/openssl rand -hex 16)
env -i HOME=/nonexistent LANG=C LC_ALL=C PATH=/usr/bin:/bin TZ=UTC \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/probe_bsim_qualification_v20.py \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --token "$probe_token" plan
env -i HOME=/nonexistent LANG=C LC_ALL=C PATH=/usr/bin:/bin TZ=UTC \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/probe_bsim_qualification_v20.py \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --token "$probe_token" run --execute
env -i HOME=/nonexistent LANG=C LC_ALL=C PATH=/usr/bin:/bin TZ=UTC \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/probe_bsim_qualification_v20.py \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --token "$probe_token" verify --require-collected
```

The audit must prove one exact invocation across the main process, child,
grandchild, runtime receipt, dummy capture and `ExecStopPost` terminal receipt;
the literal terminal tuple must be `success`/`exited`/`0`.  It also proves the
live 4-CPU, 6-GiB/8-GiB and 2,048-task controls, the read-only authority
overlays, denied writes outside the two scratch roots, the real v20 capture
runtime-evidence arguments, and durable evidence after unit collection.  Its
distinct schemas have `admission_effect = none` and can never substitute for a
typed, qualification, prearm or production receipt.  A failed token is
terminal: preserve its root and invocation-filtered journal, never retry or
delete it, and stop before materialization.  The transient unit has an exact
five-minute runtime maximum and the client has a 510-second bound.  On a
nonzero result, client timeout or missing terminal receipt, `run` retains the
launcher result and the unique invocation-filtered journal before it fails
whenever that one invocation can be proven; do not turn evidence collection
failure into a second launch.  If the user manager never created an invocation,
no invocation journal can exist: preserve the command's console output and the
prepared token root as the terminal failure instead.

Only after this host audit passes may the runtime fields be updated.  From that
same clean commit, materialize the runtime CAS objects and update only the
generated runtime fields in the intent through the supported isolated
entrypoint:

```sh
env -i HOME=/nonexistent LANG=C LC_ALL=C PATH=/usr/bin:/bin TZ=UTC \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/materialize_bsim_runtime_manifests.py \
  --write --update-intent
```

Review and commit the refreshed intent, require the same authoritative path
set to be clean again, and rerun the command once to prove it produces no
diff.  Then reverify the retained host probe with its original token.  The
verification permits the intentional refreshed-intent commit only when the
probe, v20 runner, qualification recorder, runtime loader and package
bootstrap Git blobs and working bytes are unchanged from the tested commit,
and the tested commit remains an ancestor of current `HEAD`:

```sh
env -i HOME=/nonexistent LANG=C LC_ALL=C PATH=/usr/bin:/bin TZ=UTC \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/probe_bsim_qualification_v20.py \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --token "$probe_token" verify --require-collected
```

If the original token is not still known exactly, stop; do not infer a token or
run a replacement probe under v20.  Only after this retained verification
passes may the five derived members be generated together, create-only, and
the complete six-file closed set byte-checked:

```sh
env -i HOME=/nonexistent LANG=C LC_ALL=C PATH=/usr/bin:/bin TZ=UTC \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/materialize_bsim_c10_authority.py \
  --write-closed-set
env -i HOME=/nonexistent LANG=C LC_ALL=C PATH=/usr/bin:/bin TZ=UTC \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/materialize_bsim_c10_authority.py \
  --check-closed-set
```

These commands never initialize a ledger, arm a queue or start compute.  Plain
`.venv/bin/python`, `uv run`, the console-script wrapper, and an inherited
`PYTHONPATH`, site customisation or loader environment are not v20 authority.
The generated plan binds the exact clean `HEAD` commit used for materialization.
Do not commit the five derived closed-set members, or make any other commit,
after generation: that would advance `HEAD` and make the isolated launcher
reject the authority.  Finish every required source, documentation and intent
commit before `--write-closed-set`; thereafter preserve the generated bytes as
uncommitted sealed authority until this generation is retired or executed.

The earlier `backfill-c10-fresh-v1.intent.toml` through
`backfill-c10-fresh-v17.intent.toml` identities and any generated artifacts
remain preserved as superseded or historical qualification evidence.  In
particular, the failed v4 through v8 qualifications remain historical and
keep their original execution/capture pins.  Never overwrite or silently reuse
any of those names.  The v11 plan, manifest and queue authorities were
materialized, but their qualification and coordinator ledgers were never
initialized and v11 was never qualified, armed or executed.  Preserve v11 as
the superseded, unexecuted authority.  V12 was materialized but neither ledger
was initialized and it was never qualified, armed or executed.  Its inherited
`profile.catalogue_builder_sha256` did not match the reviewed catalogue-builder
implementation, so preserve its six-file closed set as superseded evidence.
V13 was generated from a clean commit and reached its first typed systemd
invocation.  On systemd 261, `systemctl show` omitted the unset
`ExecStartPost` complex-array property instead of emitting an empty serialized
value.  The strict v13 parser interpreted that omission as a missing required
property and failed before it created an admission, allocation, scratch
coordinator, result or publication.  Its production coordinator and production
root remained absent.  The five empty service-created mode-0700 directories are
reusable bootstrap state rather than a typed result, but leave that audited
pre-write boundary untouched.  Preserve the closed set, complete unit status
and journal as historical failure evidence.  Do not retry, overwrite, clean up
or repair v13 in place.

V14 changed the pinned executor to parse that systemd serialization safely.  It
normalizes only a wholly absent optional `ExecStartPost` to empty, accumulates
repeated `ExecStartPre`, `ExecStart` and `ExecStartPost` records in order, and
still rejects missing required scalar properties, duplicate scalar properties
and every non-empty post-start command.  Its typed unit passed that boundary,
created the isolated scratch coordinator, admission, allocation and one SQLite
job, then failed before capture output creation.  In a truly fresh isolated
capture child, the standard-library `sqlite3` extension had not yet been
imported while runtime validation already required the exact pinned
`libsqlite3` mapping.  The scratch ledger atomically retained one failed job and
paused.  No typed result, production coordinator/root, qualification
ledger/root or scheduled report was created.  Preserve the complete v14 closed
set, typed root, installed failed unit state and journal.  Do not reset, retry,
overwrite, clean up or repair v14 in place.

V15 bootstrapped only that missing load step.  After both validators had
verified the exact pinned native-library authority and sealed Python
import-tree bytes, a shared helper explicitly imported stdlib `sqlite3`, read
`/proc/self/maps` and still required the exact plan-pinned resolved paths for
`libpython`, `libsqlite3` and `libcrypto`.  Import failure, unreadable or deleted
maps, or a missing pinned mapping failed closed.  `libcrypto` was not newly
bootstrapped; the sealed runtime/hash path loaded it and the same map check
retained its exact validation.  The v15 capture driver exited successfully and
retained `capture-result.json` with `status = pass` and SHA-256
`dc41606e733646dada718a42f2fdf66040f67be49de5a8fdaa1f3387dcb103d1`.
Independent verification then failed after 4.87 ms with
`capture.execution_environment.sealed_runtime.native_runtime_libraries[0]
references an unpinned external path:
/usr/lib/libpython3.14.so.1.0`.  The typed unit exited 1 and the isolated scratch
coordinator atomically retained one failed job and paused.  No canonical typed
result, qualification ledger/root, production coordinator/root or scheduled
report was created.  Preserve the complete v15 six-file closed set, typed root,
passing producer evidence, verifier failure, installed unit state and journal.
Do not reset, retry, requeue, overwrite, clean up, repair or independently
reverify v15 in place.

V16 repaired the verifier's external-file admission boundary for the exact
plan-pinned four native libraries, three host tools and installed byte-identical
unit fragment that the verifier must reopen.  It retains every file byte/digest
check and the independent runtime, tool and systemd-fragment equality checks;
arbitrary external paths and prefixes remain forbidden.  Its application
result passed with SHA-256
`9d46fcc68443f62613eee1ff1b7b9b461d1d67cb8f18247abc2207f03eed8891`,
but systemd v261 garbage-collected the successful static unit immediately under
`CollectMode=inactive`.  Post-run `show` had `ActiveState=inactive` while
`Result`, `ExecMainCode`, `ExecMainStatus` and `InvocationID` were cleared.  The
canonical journal for invocation `7a70e5cb271940aabf05937ee56fc487`
contains no `SERVICE_RESULT`, `EXIT_CODE` or `EXIT_STATUS`; `JOB_RESULT=done`
covers only the start job.  Inactive/nonfailed state and Type=exec's clean
signal handling do not prove the literal success/exited/0 gate.  V16 is
terminal: preserve its result, runtime and journal evidence, and do not retry,
reset or initialize qualifications.

V17 retained the verifier repair and added the plan-pinned create-only
`scripts/record_bsim_typed_terminal.py` `ExecStopPost` boundary.  Its
`terminal-evidence.json` binds the application result, recorder bytes,
installed reviewed unit, invocation ID and literal
`SERVICE_RESULT`/`EXIT_CODE`/`EXIT_STATUS` tuple before systemd can collect the
unit.  That typed canary passed with the literal `success`/`exited`/`0` tuple.
The first OpenSSL qualification then failed before Ghidra started because its
direct wrapper omitted the worker cgroup-evidence arguments required by the
sealed capture path.  The qualification ledger retained one failed job and
paused; no qualification or production vector was published.  Preserve the
complete v17 closed set, typed result and terminal receipt, failed qualification
attempt, ledger, capture registry and journal.  Do not retry, reset, overwrite,
clean up or repair v17 in place.

V18's typed canary and all ten systemd-qualified library canaries passed.  Its
first prearm receipt then blocked before arming because
`verify_typed_canary` required the manifest's canonical string
`exact_identity` to be a dictionary.  The exact reconstructed descriptor was
otherwise identical.  The rejected arm left the v18 production coordinator
disarmed at generation one with 2,220 queued jobs, no production attempts,
workers or admissions.  Preserve the v18 closed set, runtime, qualification
and typed evidence, blocked prearm receipt and coordinator exactly; do not
retry, reset, delete or repair v18 in place.

V19 corrected the `exact_identity` type check, passed its own typed canary and
all ten fresh systemd qualifications, and synced the production coordinator in
the disarmed generation-one state.  Its prearm receipt then blocked before
arming because `verify_typed_canary` required a top-level
`vector_hash_collision_count` field in the passing
`fidb-bsim-independent-capture-verification/v1` receipt.  That schema never
emits the field: the independent verifier rejects a collision before returning
pass, while the retained capture normalization and cell-seal relationship
record the zero-collision result.  The v19 coordinator remains disarmed with
2,220 queued jobs, no attempts, no arm authority, no admission receipt and no
production worker.  Preserve its closed set, typed and qualification evidence,
coordinator and blocked prearm receipt exactly; do not retry, arm, reset, delete
or repair v19 in place.  V20 removes only the nonexistent-field requirement and
retains the verifier status, canonical relationship hashes, program-count and
collision relationships.

V20 keeps the typed terminal boundary and the plan-pinned qualification
service plus a create-only qualification `ExecStopPost` recorder.  Its
supervisor must receive a valid 32-lowercase-hex systemd `INVOCATION_ID` before
spawning the qualification runner and must preserve it in every isolated child.
The first qualification runner creates one fixed runtime receipt proving the
exact unit cgroup and sandbox; every later runner must reuse those exact bytes,
and all ten capture results bind that single receipt.  The terminal receipt
binds the same invocation, generated plan, recorder, reviewed and installed
unit bytes, and literal `success`/`exited`/`0` tuple.  The successor uses v20
paths so create-only generation proves that no v17 plan, queue, runtime, result
or journal evidence is replaced.  Although the qualification unit mounts only
the v20 runtime and report roots writable below the project, it overlays the
already sealed `materialized-plan.json` and `typed-canary/` evidence root
read-only so a qualification child cannot damage those irreplaceable inputs.
Earlier generated queues carrying a stale hard-coded campaign name are not
coherent successor authorities.

V20 retains the sealed execution environment introduced by V12 as well as the
capture implementation.
The generated profile binds bytewise sorted SHA-256 manifests over every
regular file below `/opt/ghidra`, the complete selected Java home, the Python
standard library, the complete project `src/` tree (excluding only
`__pycache__`) and the venv site-packages tree.  It also pins the resolved
Python executable, `pyvenv.cfg`, native libpython/SQLite/OpenSSL/zstd mappings,
the exact Git/sensors/systemctl/zstd tools, Java 21 runtime version and fixed
`-Xms256m -Xmx4g -XX:ActiveProcessorCount=4` options.  The isolated launchers
use `-I -S -B`, a required-absent pycache prefix, a minimal environment and
immediate pre-use revalidation before delayed Python/JVM execution.

The Linux kernel, dynamic loader, the named base OS library/userland closure,
and the initial user-level Python/unit/bootstrap bytes used to perform the
self-check remain an explicit deployment TCB.  This is reproducibility and
operator-drift protection, not a defense against a same-user adversary that can
replace the checker while it is executing; an adversarial deployment would
need an externally verified, root-owned immutable snapshot.  Each systemd
worker must retain evidence for its exact unit fragment, absence of drop-ins,
mount namespace, four-CPU quota, 6-GiB `MemoryHigh`, 8-GiB `MemoryMax` and
2,048-task limit.  Runtime, source, unit, mount or cgroup drift stops admission;
never repair it by loosening a comparison.

The successor reuses the normal FID coordinator SQLite schema and lifecycle
through the typed BSim resolver and worker.  Never initialize or repair that
ledger with `sqlite3`; use `fidb-poc bsim-queue` materialization, sync,
inspection, recovery and worker commands.  Reviewed queue TOML remains the
arming authority.  The generated queue has `armed = false`,
`finish_started_batch = true`, `chain_batches = false` and tail fill disabled.
Arming and starting are separate reviewed transitions; `start-block` admits
only the next explicit library and no completion may admit its successor.
The separately pinned `qualification_execution` runtime and
`scripts/supervise_bsim_c10_v20.py` are scratch-canary qualification-only.  For a
plan carrying that table, the supervisor rejects arming, production, and every
direct production-chunk path before it opens the qualification ledger or takes
its runtime lock.  Production may later proceed only through the typed
`fidb-poc bsim-queue` coordinator lifecycle; the qualification ledger can never
substitute for `coordinator.sqlite3`.

Every claim owns one whole source cell.  It rehashes the exact ordered object
paths in the selected cell seal, copies them into an isolated attempt, creates
a new Ghidra project, imports and analyzes one Program per object, then invokes
the official pinned BSim exporter.  Acceptance requires structured
function/skip/error reconciliation, full-vector normalization, zero
64-bit-hash/full-vector conflicts, a scratch H2 commit/dump round trip, strict
content-bundle reopen, separate provenance verification and a relationship-
complete `fidb-bsim-cell-seal/v1`.  A subprocess exit code is never enough.
Preserve Ghidra's executable MD5 compatibility key but independently bind every
input, Program, receipt and output with SHA-256.

The v6 authority failed after recording valid partial evidence because its
fresh-object entrypoint still enforced the superseded complete-only status
check.  The v7 OpenSSL capture passed generator, reconciliation, H2 and bundle
verification, but its wrapper incorrectly compared the 1,110 imported Programs
with the 1,088 Programs that emitted signature XML instead of reconciling the
remaining 22 clean zero-signature Programs.  The v8 authority qualified eight
strata before Readline exposed a second wrapper assumption: 43 imported object
occurrences included eight exact executable-MD5 aliases and therefore
reconciled to 35 canonical Programs.  Preserve all runtimes and logs.  The v9
authority proved the corrected entrypoint and wrapper across nine strata before
an operator-requested pause preserved a partial GMP H2 attempt.  The v10
authority then qualified all ten exact library strata while production remained
disarmed.  The unexecuted v11 authority introduced a fresh create-only design
whose contract derives the canonical denominator from the verified Program
mapping and distinguishes `vectorized`, `partial-vectorized`, quarantined
`incomplete-vectorized`, and clean `zero-signature` Programs. An incomplete
Program retains its exact missing and unexpected function set; it must never be
expanded to make every otherwise emitted eligible function look missing.
V12 retained that capture contract and added the complete runtime
seal described above, but was superseded before execution by its stale
catalogue-builder alias.  V20 retains both boundaries and closes every direct
file alias before admission.  It may admit a partial asset only when Ghidra wrote
an explicit vectorless primary descriptor for every missing eligible function,
H2 preserves the same omission identity, unexplained errors and vector-hash
conflicts are zero, the asset has no more than one omission, and the rate is no
more than 100 ppm.  Never relabel such a descriptor as a vector, delete it from
the denominator, or broaden these limits to make a cell pass.  The known
OpenSSL MIPS O0 `ctr_update` omission is the exact motivating case; any other
pattern outside the closed limits must stop the batch and preserve evidence.

Each capture stage starts its external command in a new process group.  A stage
timeout sends `SIGTERM` to that whole group, waits a bounded grace period, then
sends `SIGKILL` and records both the cleanup outcome and combined output in the
stage log.  Do not replace this with a direct-child-only timeout: that can leave
Ghidra JVM descendants running after the cell has failed.  The capture process
also forwards an outer `SIGTERM` through this bounded cleanup before returning a
signal-derived failure, so the isolated stage group cannot escape the cell
wrapper's outer timeout.

The worker requires a fresh digest-bound allocation receipt over the exact
plan, manifest, library chunk, dispatch/qualification authority and host facts.
The fresh path is conservatively capped at ten workers until fresh-import
concurrency evidence qualifies a named small/medium stratum.  OpenSSL, GMP,
large, unknown and timeout-sensitive strata remain capped at ten; never apply
a historical 32-worker retained-project result to fresh analysis.  Workers
operate across cells and never cooperate inside one cell.

Retained analyzed projects may be copied only for semantic comparison.  Do not
rebuild from current recipes and do not recover objects from FIDB/FIDBF
containers.  Publication follows independent verification.  BSim evidence
does not relax any existing FID relationship, lane-import or retention gate,
and no work tree is pruned before all of them pass.  Fresh capture therefore
rejects `--prune-work-after-pass` until those FID retention gates are integrated
with the successor worker; preserve the work tree as diagnostic evidence.

The successor production path is enabled only behind the guarded admission
chain.  The generated queue remains disarmed until the complete chain and every
declared library stratum have been reviewed together.  Before the ten exact
library qualifications, run a typed scratch canary through the same v20 queue
resolver, claim fence, isolated runtime, cgroup evidence, capture and terminal
evidence path that production will use.  It must use `typed_canary_root`, an
isolated scratch coordinator and a scratch output; it must never sync, arm or
claim from the production coordinator.  A passing typed canary does not waive
the ten exact library canaries.  Those canaries use the separate
`qualification-ledger.sqlite3`; production uses `coordinator.sqlite3`.  Never
alias or replace any scratch or qualification database with the production
database.  `arm`, `start-block` and `run` can proceed only through all of these
jointly enforced controls:

- a passing representative typed-path scratch canary, its matching create-only
  terminal-evidence receipt, and ten fresh exact library-stratum qualification
  receipts for v20; the fixed qualification-worker runtime receipt and the
  qualification terminal receipt must bind one exact service invocation, and
  every qualification capture result must embed that runtime-evidence binding;
- a digest-bound prearm receipt proving the idle main FID ledger, disarmed
  historical C53 path, all ten fresh qualifications, their systemd worker
  evidence and the matching `success`/`exited`/`0` terminal tuple;
- a durable arm/admission binding for the exact queue SHA-256 and no-chain
  policy;
- one global allocation-generation fence that prevents multiple otherwise
  valid receipts from exceeding the resolved cap;
- an atomic fail-and-pause/expiry-stop transition, so no second cell can lease
  after the first failure; and
- a success-only 222-cell library drain requiring the exact complete count and zero
  failed, blocked, queued or live cells.

The release order is fixed: focused regressions, complete backend and control-
panel gates, the opt-in host-shaped transient qualification probe, create-only
v20 materialization and byte check, the typed scratch canary, all ten fresh
exact qualifications, fresh prearm, exact arm, and then an explicit OpenSSL
`start-block`.  Stop at the first red gate and leave production disarmed.  Do
not admit SQLite or any later library until OpenSSL has drained all 222 cells
successfully and its evidence has been reviewed.

The typed-canary mount target must exist before systemd constructs the service
namespace.  After the v20 closed set has been generated and byte-checked, create
only that empty, operator-owned mode-0700 root, install the byte-identical
reviewed unit at its exact user-unit path, and reload the user manager:

```sh
install -d -m 0700 /home/grayadmin/Projects/circl/FIDB-POC-unified/var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20/typed-canary
install -d -m 0700 /home/grayadmin/.config/systemd/user
install -m 0644 operations/fidb-bsim-typed-canary-v20.service /home/grayadmin/.config/systemd/user/fidb-bsim-typed-canary-v20.service
systemctl --user daemon-reload
systemd-analyze --user verify /home/grayadmin/.config/systemd/user/fidb-bsim-typed-canary-v20.service
```

Do not pre-populate the root: the CLI accepts only the exact empty bootstrap
root (or the five empty service-created environment directories) before its
first evidence write.  Inspect the read-only authority check, then start the
single reviewed unit and retain its complete status and journal:

```sh
env -i /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/bsim_isolated_cli.py \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --source-root /home/grayadmin/Projects/circl/FIDB-POC-unified/src \
  --site-packages /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/lib/python3.14/site-packages \
  -- bsim-queue typed-canary \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --queue /home/grayadmin/Projects/circl/FIDB-POC-unified/bsim/backfill-c10-fresh-v20.typed-canary.queue.toml \
  --check
/usr/bin/systemctl --user start fidb-bsim-typed-canary-v20.service
/usr/bin/systemctl --user status fidb-bsim-typed-canary-v20.service --no-pager --full
/usr/bin/journalctl --user-unit fidb-bsim-typed-canary-v20.service --no-pager
```

`Type=exec` makes a successful `systemctl start` only a launch result, not a
completed-canary result.  The reviewed `ExecStopPost` invokes the plan-pinned
terminal recorder with systemd's `SERVICE_RESULT`, `EXIT_CODE`, `EXIT_STATUS`
and `INVOCATION_ID`.  It creates `terminal-evidence.json` exactly once and binds
the exact canonical result, recorder and installed-unit bytes.  Rerun the exact
isolated `typed-canary --check` command above after termination; it must validate
that receipt's `success`/`exited`/`0` tuple and matching invocation ID, then
print the retained canonical result with `status = pass`, exactly one complete
job, no other job states, no active block, and
`production_admission_effect = none`.  A failed unit, missing or invalid result,
or missing/conflicting terminal receipt is a terminal gate: preserve the root,
complete journal and unit evidence, and do not reset, delete, retry or initialize
qualifications under that generation.

Require that retained passing typed result before initializing the separate
v20 qualification ledger.  Initialization remains a direct, isolated operator
action outside the qualification service because it does not spawn a resolver
or worker.  It creates the qualification ledger, progress journal and scheduled
report root that the reviewed unit later mounts writable:

```sh
env -i HOME=/nonexistent LANG=C LC_ALL=C PATH=/usr/bin:/bin TZ=UTC \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/supervise_bsim_c10_v20.py \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --plan /home/grayadmin/Projects/circl/FIDB-POC-unified/bsim/backfill-c10-fresh-v20.toml \
  --manifest /home/grayadmin/Projects/circl/FIDB-POC-unified/var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20/materialized-plan.json \
  init --execute
install -m 0644 operations/fidb-bsim-qualification-v20.service /home/grayadmin/.config/systemd/user/fidb-bsim-qualification-v20.service
systemctl --user daemon-reload
systemd-analyze --user verify /home/grayadmin/.config/systemd/user/fidb-bsim-qualification-v20.service
```

Do not run `canaries --execute` directly.  Start exactly the reviewed static
qualification unit once and do not enable or restart it.  `Type=exec` returns
after the service process is successfully executed, not after the ten canaries
finish.  Capture its nonempty 32-lowercase-hex invocation immediately; the
supervisor rejects a missing or malformed value, or a process outside the sole
`0::.../fidb-bsim-qualification-v20.service` cgroup-v2 hierarchy, before it
opens the ledger or spawns its first child:

```sh
/usr/bin/systemctl --user start fidb-bsim-qualification-v20.service
qualification_invocation=$(/usr/bin/systemctl --user show fidb-bsim-qualification-v20.service --property=InvocationID --value)
test "${#qualification_invocation}" -eq 32
case "$qualification_invocation" in (*[!0-9a-f]*|'') exit 1;; esac
/usr/bin/systemctl --user status fidb-bsim-qualification-v20.service --no-pager --full
```

Poll that service state and the fixed create-only
`var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20/qualification-terminal-evidence.json`;
never issue a second start.  After termination, retain only the canonical
journal for the captured invocation, then run the direct read-only supervisor
status check:

```sh
/usr/bin/systemctl --user show fidb-bsim-qualification-v20.service --property=ActiveState --property=SubState --property=Result --property=ExecMainCode --property=ExecMainStatus --no-pager
/usr/bin/journalctl _SYSTEMD_INVOCATION_ID="$qualification_invocation" --no-pager
env -i HOME=/nonexistent LANG=C LC_ALL=C PATH=/usr/bin:/bin TZ=UTC \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/supervise_bsim_c10_v20.py \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --plan /home/grayadmin/Projects/circl/FIDB-POC-unified/bsim/backfill-c10-fresh-v20.toml \
  --manifest /home/grayadmin/Projects/circl/FIDB-POC-unified/var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20/materialized-plan.json \
  status
```

The status gate is ten complete canary chunks, ten still-planned production
chunks, ten complete jobs, 2,210 planned jobs and a disarmed campaign.  Do not
accept it unless the fixed
`qualification-worker-runtime/runtime-evidence.json` proves the reviewed unit,
sandbox and captured invocation; every qualification receipt binds that same
invocation; and `qualification-terminal-evidence.json` proves the same plan,
recorder, reviewed and installed unit identities and exact
`success`/`exited`/`0` tuple.  A missing, conflicting or failed receipt is a
terminal gate: preserve the complete root, unit state and one-invocation
journal, and do not retry.  Do not copy any earlier typed result, terminal
receipt or qualification receipt into the v20 namespace.
Only after that status passes may a fresh prearm receipt be created below
`var/fidb-bsim/scheduled-c10-20261015-v20/`, followed by exact queue arming and
the explicit OpenSSL-only `start-block` described below.

The qualification unit is deliberately host- and checkout-specific.  It binds
the installed fragment digest, exact `ExecStartPre`, `ExecStart` and
`ExecStopPost`, absence of drop-ins, effective cgroup limits and a mount
namespace in which only the v20 runtime and report roots are writable below the
project.  The sealed `materialized-plan.json` and completed `typed-canary/`
root are overlaid read-only inside that writable runtime root.  Do not run
`canaries --execute` directly, add a drop-in, or broaden `ReadWritePaths`; any
such drift invalidates the result.

The following production transition is state-changing and requires separate
operator authorization after every preceding v20 gate is green.  Run the
digest review and transition in the same Bash shell.  First derive and display
the exact closed-set identities; stop and compare all three hashes with the
reviewed byte-check before continuing:

```bash
set -euo pipefail

readonly project_root=/home/grayadmin/Projects/circl/FIDB-POC-unified
readonly venv_python="$project_root/.venv/bin/python"
readonly source_root="$project_root/src"
readonly site_packages="$project_root/.venv/lib/python3.14/site-packages"
readonly isolated_launcher="$project_root/scripts/bsim_isolated_cli.py"
readonly preflight_runner="$project_root/scripts/preflight_bsim_c10.py"

readonly generated_plan="$project_root/bsim/backfill-c10-fresh-v20.toml"
readonly manifest="$project_root/var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20/materialized-plan.json"
readonly disarmed_queue="$project_root/bsim/backfill-c10-fresh-v20.queue.toml"
readonly armed_queue="$project_root/bsim/backfill-c10-fresh-v20.armed.queue.toml"

readonly runtime_root="$project_root/var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20"
readonly report_root="$project_root/var/fidb-bsim/scheduled-c10-20261015-v20"
readonly coordinator_state="$runtime_root/coordinator.sqlite3"
readonly qualification_ledger="$runtime_root/qualification-ledger.sqlite3"
readonly historical_c53_ledger="$project_root/var/fidb-bsim/c53-bsim-backfill-v1.sqlite3"
readonly main_fid_ledger="$project_root/var/fidb-coordinator/ledger.sqlite3"
readonly expected_active_jobs=2220

sha256_of() {
  local digest remainder
  read -r digest remainder < <(/usr/bin/sha256sum -- "$1") || return 1
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
  /usr/bin/printf '%s\n' "$digest"
}

for authority in \
  "$generated_plan" \
  "$manifest" \
  "$disarmed_queue" \
  "$armed_queue"
do
  test -f "$authority"
  test ! -L "$authority"
done

manifest_sha256="$(sha256_of "$manifest")"
disarmed_queue_sha256="$(sha256_of "$disarmed_queue")"
armed_queue_sha256="$(sha256_of "$armed_queue")"
readonly manifest_sha256 disarmed_queue_sha256 armed_queue_sha256

/usr/bin/printf '%s  %s\n' \
  "$manifest_sha256" "$manifest" \
  "$disarmed_queue_sha256" "$disarmed_queue" \
  "$armed_queue_sha256" "$armed_queue"
```

Only after that manual comparison succeeds, continue in the same shell.  The
first `sync` is the guarded virgin-to-disarmed generation-one transition.  The
prearm path must be fresh, and `arm` must finish within its five-minute
validity window.  Omit `--arm-receipt` and `--admission-receipt` so the CLI
derives and enforces both content-addressed paths:

```bash
/usr/bin/env -i \
  "$venv_python" \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  "$isolated_launcher" \
  --project-root "$project_root" \
  --source-root "$source_root" \
  --site-packages "$site_packages" \
  --authority-queue "$disarmed_queue" \
  -- bsim-queue sync \
  --project-root "$project_root" \
  --state "$coordinator_state" \
  --queue "$disarmed_queue" \
  --full

prearm_nonce="$(/usr/bin/date -u +%Y%m%dT%H%M%SZ)-$$"
prearm_receipt="$report_root/prearm-$prearm_nonce.json"
readonly prearm_nonce prearm_receipt
test ! -e "$prearm_receipt"
test ! -L "$prearm_receipt"

/usr/bin/env -i \
  HOME=/nonexistent \
  LANG=C \
  LC_ALL=C \
  PATH=/usr/bin:/bin \
  TZ=UTC \
  "$venv_python" \
  -I -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  "$preflight_runner" \
  --project-root "$project_root" \
  --plan "$generated_plan" \
  --manifest "$manifest" \
  --c10-ledger "$qualification_ledger" \
  --c53-ledger "$historical_c53_ledger" \
  --fid-ledger "$main_fid_ledger" \
  --output "$prearm_receipt"

arm_result="$(
  /usr/bin/env -i \
    "$venv_python" \
    -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
    "$isolated_launcher" \
    --project-root "$project_root" \
    --source-root "$source_root" \
    --site-packages "$site_packages" \
    --authority-queue "$armed_queue" \
    -- bsim-queue arm \
    --project-root "$project_root" \
    --state "$coordinator_state" \
    --queue "$armed_queue" \
    --expected-sync-generation 1 \
    --expected-active-jobs "$expected_active_jobs" \
    --expected-queue-sha256 "$armed_queue_sha256" \
    --expected-manifest-sha256 "$manifest_sha256" \
    --predecessor-queue "$disarmed_queue" \
    --expected-predecessor-queue-sha256 "$disarmed_queue_sha256" \
    --prearm-receipt "$prearm_receipt"
)"
readonly arm_result
/usr/bin/printf '%s\n' "$arm_result"

arm_receipt_relative="$(
  /usr/bin/printf '%s\n' "$arm_result" |
    /usr/bin/env -i \
      LANG=C LC_ALL=C PATH=/usr/bin:/bin TZ=UTC \
      "$venv_python" \
      -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
      -c 'import json, re, sys
from pathlib import PurePosixPath
document = json.load(sys.stdin)
reference = document.get("arm_receipt")
if (
    not isinstance(reference, dict)
    or set(reference) != {"path", "bytes", "sha256"}
    or not isinstance(reference.get("path"), str)
):
    raise SystemExit("arm output lacks its exact receipt reference")
path = PurePosixPath(reference["path"])
if (
    path.parent
    != PurePosixPath(
        "var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20/admissions"
    )
    or re.fullmatch(r"[0-9a-f]{64}\.json", path.name) is None
):
    raise SystemExit("arm output has an unsafe receipt path")
print(path.as_posix())'
)"
readonly arm_receipt_relative

case "$arm_receipt_relative" in
  var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20/admissions/*.json) ;;
  *)
    /usr/bin/printf 'unexpected arm receipt path: %s\n' \
      "$arm_receipt_relative" >&2
    exit 1
    ;;
esac

arm_receipt="$project_root/$arm_receipt_relative"
readonly arm_receipt
test -f "$arm_receipt"
test ! -L "$arm_receipt"
```

Stop after arming.  Review the printed generation-two coordinator state and
the exact content-addressed arm receipt before separately authorizing the first
library.  Only then continue in the same shell with the single OpenSSL
`start-block`; omitting `--admission-receipt` makes the CLI derive its exact
content-addressed path:

```bash
/usr/bin/env -i \
  "$venv_python" \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  "$isolated_launcher" \
  --project-root "$project_root" \
  --source-root "$source_root" \
  --site-packages "$site_packages" \
  --authority-queue "$armed_queue" \
  -- bsim-queue start-block \
  --project-root "$project_root" \
  --state "$coordinator_state" \
  --queue "$armed_queue" \
  --batch c10-openssl \
  --expected-sync-generation 2 \
  --expected-active-jobs "$expected_active_jobs" \
  --arm-receipt "$arm_receipt"
```

The standalone prearm verifier intentionally uses `-I -B`, not `-I -S`: the
virtualenv editable install supplies the project source and required
third-party modules.  A `-S` entrypoint would require a separate authenticated
bootstrap; merely adding `src/` is insufficient.  The queue lifecycle still
enters through the `-I -S -B` isolated launcher.
The 2,220 active jobs are the production coordinator's ten 222-cell batches;
they are distinct from the qualification supervisor's final 2,210 planned and
ten complete jobs.  Neither `arm` nor `start-block` accepts `--execute`.

The preflight receipt is valid for at most five minutes and is recomputed at
arm time.  The deterministic arm receipt binds the coordinator path, immutable
armed successor queue, exact disarmed predecessor, plan, manifest, preflight,
source and target generations, population and no-chain policy.  Its required
path is `admissions/<arm_id>.json`, which `arm` derives when `--arm-receipt` is
omitted; exact publication is retry-safe, and an
already-completed transition may be replayed as an idempotent inspection after
the preflight expires.  The coordinator rechecks the predecessor generation,
path and disarmed state inside the armed sync transaction, so concurrent arm
callers cannot advance the generation twice.  Initial synchronization is a
guarded virgin generation-zero to disarmed generation-one transition; only an
exact generation-one replay is accepted before arming.  Arming is the sole
generation-one to generation-two transition and durably binds both the queue
configuration SHA-256 and arm-authority ID.  Post-arm synchronization is
rejected.  Each explicit `start-block`
creates a content-addressed library
admission; a worker rejects any other active block.  The first worker creates
the sole allocation-generation document for that admission.  A later receipt
with a different resolved cap conflicts at the same generation path, and all
worker ordinals lock below that common generation rather than below an
individual short-lived receipt.

Worker failure records the fenced job transition and queue pause in one SQLite
transaction.  Lease expiry automatically records a durable stop without
silently re-leasing the expired work.  For v20, every manual coordinator
recovery mutation is deliberately disabled: `pause`, `disarm-for-recovery`,
`recover-expired`, resume, reconfiguration and every requeue command require a
future separately reviewed minimal recovery authority.  Do not bypass that
boundary with the generic console script or a direct SQLite edit.

The emergency action is host-level service termination of the exact numbered
instances from the allocation receipt, for example:

```sh
/usr/bin/systemctl --user stop \
  fidb-bsim-worker@1.service fidb-bsim-worker@2.service
```

Stop every admitted instance, retain the armed ledger and attempts unchanged,
and do not restart any worker until a successor recovery authority has been
reviewed.  `Restart=no` and the prohibition on `enable --now` are part of this
boundary.  After a successful drain, the worker that closes the block and all
peers exit without admitting a successor; a different active admission still
fails closed.

The normal worker template is
`operations/fidb-bsim-worker@.service`; its reviewed environment example is
`operations/bsim-worker.env.example`.  Install them manually rather than
generating a unit from a shell script:

```bash
install -m 0600 operations/bsim-worker.env.example \
  "$HOME/.config/fidb-factory/bsim-worker.env"
install -m 0644 operations/fidb-bsim-worker@.service \
  "$HOME/.config/systemd/user/fidb-bsim-worker@.service"
systemctl --user daemon-reload
```

After a reboot or service-manager restart, do not assume an allocation receipt
is still current and do not use `enable --now`.  First inspect the durable queue
and preserved attempts, then inspect only the explicitly reviewed instances:

```bash
env -i /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/bsim_isolated_cli.py \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --source-root /home/grayadmin/Projects/circl/FIDB-POC-unified/src \
  --site-packages /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/lib/python3.14/site-packages \
  --authority-queue /home/grayadmin/Projects/circl/FIDB-POC-unified/bsim/backfill-c10-fresh-v20.armed.queue.toml \
  -- bsim-queue status \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --state /home/grayadmin/Projects/circl/FIDB-POC-unified/var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20/coordinator.sqlite3 \
  --full
env -i /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/bin/python \
  -I -S -B -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  /home/grayadmin/Projects/circl/FIDB-POC-unified/scripts/bsim_isolated_cli.py \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --source-root /home/grayadmin/Projects/circl/FIDB-POC-unified/src \
  --site-packages /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/lib/python3.14/site-packages \
  --authority-queue /home/grayadmin/Projects/circl/FIDB-POC-unified/bsim/backfill-c10-fresh-v20.armed.queue.toml \
  -- bsim-queue doctor \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --state /home/grayadmin/Projects/circl/FIDB-POC-unified/var/fidb-bsim/c10-bsim-fresh-sealed-generation-v20/coordinator.sqlite3
/usr/bin/systemctl --user status 'fidb-bsim-worker@*.service'
/usr/bin/journalctl --user -u 'fidb-bsim-worker@*.service' -n 200
```

Issue a new short-lived worker allocation only after read-only authority and
resolution preflight.  Start no more numbered instances than its exact
`resolved_workers`, and never reuse the environment file for another chunk.
`bsim-queue doctor --services` deliberately refuses generic FID service
inspection; the commands above are the BSim-specific read-only inspection
path.  Unexpected live leases require stopping the exact services and a new
reviewed recovery authority.  Failed or interrupted attempts remain evidence;
do not delete, requeue or recover them through an ambient CLI.

### v21 OpenSSL restart boundary

Generation v21 is the current-runtime successor to the sealed v20 campaign.
It is a new authority, coordinator ledger, qualification ledger, report root,
typed-canary root and set of systemd units; v20 remains immutable failure and
comparison evidence. The v21 closed set retains the reviewed ten-library C10
shape, but the authorised production scope for this restart is only
`production-01-openssl` / `c10-openssl`. Do not admit SQLite or any later
library without a separate user instruction and fresh resolution preflight.

Two OpenSSL cells are known deterministic Ghidra 12.1.2 generator failures:
positions 70 and 76, exact identities
`openssl@3.5.8:linux-arm32-gcc-12:optimization_o3` and
`openssl@3.5.8:linux-arm32-gcc-13:optimization_o3`. The retained v20 attempts
show the same `Conditional execution: Illegal op in iblock` failure for
`ch_on_transport_params`; Ghidra emits neither a vector nor a primary
vectorless descriptor. Never synthesize that descriptor. Before v21 is armed,
resolve those exact v21 jobs, verify their source-cell seals and exact
identities against v20, then use the supported `quarantine-pathological`
transition while the queue is paused, disarmed and lease-free. The quarantine
reason must cite the v20 job IDs and retained attempt paths. Any changed job,
source seal, position, function or failure class requires new investigation.

The v21 admission sequence otherwise remains the standard closed-set chain:
commit the reviewed v21 intent and implementation, run the pre-seal host
probe, refresh runtime manifests through the supported materializer, commit
those pins, materialize the closed set create-only, qualify all ten reviewed
strata plus the typed canary, run pre-arm, synchronize generation one, apply
the exact two-job quarantine, arm generation two, run resolution preflight for
OpenSSL, create only the OpenSSL start block, and start no more worker units
than its allocation receipt authorises. A successful OpenSSL drain with the
two recorded quarantines is a bounded 220/222 result, not evidence that the
missing functions or cells passed.

V21 was never armed and neither its production nor qualification ledger was
initialized. Its direct one-cell and two-cell diagnostics passed exact
semantic verification, but a later four-cell diagnostic stopped after BSim
signature generation when the sealed Java-home manifest changed. All four
attempts had completed import and generation; preserve their
`capture-result.json` files as terminal diagnostic evidence and do not retry
or reinterpret them as a concurrency failure.

The v21 Java-home manifest followed `/usr/lib/jvm/java-21-openjdk/man` into the
machine-wide `/usr/share/man` tree. Unrelated package manual-page updates
therefore changed 28 manifest rows even though the Java executable digest and
runtime version were unchanged. Generation v22 corrects that authority
boundary by requiring the exact logical exclusion `./man`. The manifest still
follows and seals Java's runtime-relevant `conf` tree and all other Java-home
content; no arbitrary exclusion is accepted, and a missing, renamed or
non-directory `./man` path fails closed. This is a boundary correction, not a
relaxation of runtime identity.

V22 was the executable successor after that incident. It has distinct
intent, generated plan, manifest, queues, runtime/report roots, qualification
evidence and systemd units. V21 remains preserved. Apply the same complete
typed-canary, ten-stratum qualification, prearm, two-job OpenSSL quarantine,
arm and resolution gates before admitting `c10-openssl`; no later library is
authorized. A passing diagnostic capture or concurrent throughput sample
cannot substitute for that chain.

V22 reached its isolated typed canary but failed closed before qualification
or production initialization. Preserve invocation
`5b2f7587e66448beaf3141cba8cdcdd8`, its terminal evidence and the complete
typed-canary root. Fresh import, signature generation, H2 creation and ingest
all completed, but Ghidra's `BulkSignatures.dumpSigs` constructed a
`QueryName` with its unchanged 1,000-function default. The SQLite canary had
1,450 vectorized functions, so the returned XML was truncated and exact
semantic comparison correctly rejected it. A read-only query against the
preserved H2 database with `maxfunc` bound to the sealed 1,450-function count
recovered all signatures and reproduced both aggregate and per-Program
semantic SHA-256 values exactly. This is a validation-export defect, not an H2
ingest loss and not permission to accept the truncated result.

V23 is the sole successor after that terminal gate. Its bulk dumper uses the
same public `QueryName`/`ResponseName` database path but sets `maxfunc` per
Program to the already sealed `signatures_emitted + functions_omitted` count
from `semantic-summary.json`. Missing, non-integer, zero, negative or
Java-integer-overflowing bounds fail before the database is opened. V22 must
not be reset or retried. V23 requires a new closed set, typed canary, all ten
exact qualifications and the remaining standard admission chain; only
OpenSSL is authorized for production.

V23 passed its typed canary and all ten exact qualification strata, but its
production ledger was never initialized. The final admission review found
that the generic queue CLI correctly refuses BSim ledgers while the sealed
BSim CLI did not expose the required `quarantine-pathological` transition.
Do not bypass the workload guard or call coordinator internals. V24 is the
successor authority: it adds only that exact evidence-preserving transition
to the sealed BSim command surface and launcher allowlist, retains v23 as
immutable qualification evidence, and must repeat the closed-set and
qualification gates. Invoke quarantine only after generation-one sync and
before arm, against the exact two reviewed OpenSSL job IDs and with the v20
attempt paths in the reason. The queue must remain paused, disarmed and
lease-free. All other v21 OpenSSL scope and bounded 220/222 requirements
remain unchanged.

V24 passed its host probe, typed canary and all ten exact qualification
strata, then initialized its production coordinator in the disarmed
generation-one state with 2,220 queued jobs and no attempts, leases or
admission. The final quarantine transition remained unreachable: initial sync
correctly left the disarmed queue unpaused, the coordinator correctly required
a paused queue for quarantine, and the sealed command surface correctly
disabled the separate recovery `pause` mutation. Do not edit the ledger,
bypass the workload guard, or repair v24 in place. Preserve its coordinator,
closed set and qualification evidence exactly.

V25 is the successor authority. Its typed BSim quarantine handler requests the
coordinator's narrow atomic safety transition: only a disarmed queue may be
paused and quarantine the exact reviewed jobs in the same transaction. An
armed queue, live lease, changed count, changed job state or changed batch
still fails atomically. The generic coordinator quarantine keeps its prior
pre-paused default. V25 must repeat the host probe, closed-set, typed-canary,
ten-stratum qualification and prearm gates. After generation-one sync, apply
only the two reviewed OpenSSL quarantines, require paused/disarmed/lease-free
status with 220 queued and two failed OpenSSL jobs, then arm generation two,
resolve and admit only `c10-openssl`, and start no more workers than the fresh
allocation receipt authorizes.

V25 passed its host probe, typed canary and all ten exact qualification strata,
then initialized its production coordinator in the disarmed generation-one
state with 2,220 queued jobs and no attempts, leases or admission. Its prearm
receipt blocked before quarantine or arm because the prearm verifier's
duplicated worker-code key list omitted `bulk_signature_dumper`, while the
correct typed cell seal included and bound that file. The rejection was a
validation false negative, not missing provenance. Preserve the v25 closed set,
typed and qualification evidence, production coordinator and blocked prearm
receipt exactly; do not retry, arm, quarantine, reset or repair v25 in place.

V26 is the sole successor after that terminal gate. It adds the missing
`bulk_signature_dumper` identity to the exact prearm recomputation and a key-set
parity regression test against the sealing worker, without weakening any file,
digest or equality check. V26 requires a new host probe, closed set, typed
canary, all ten exact qualifications and the complete prearm chain. After
generation-one sync, apply only the two reviewed OpenSSL quarantines, require
paused/disarmed/lease-free status with 220 queued and two failed OpenSSL jobs,
then arm generation two, resolve and admit only `c10-openssl`, and start no
more workers than the fresh allocation receipt authorizes.

V26 subsequently passed the host probe, typed canary, all ten exact
qualification strata and the complete prearm chain. Generation one contained
2,220 queued jobs. The two reviewed deterministic OpenSSL failures were
quarantined atomically, leaving the coordinator paused and disarmed with 220
queued and two failed OpenSSL jobs, no live leases and no admission. Guarded
arm reached generation two, but deliberately preserved that quarantine pause;
the sealed surface disables a separate resume, so `start-block` rejected the
still-paused coordinator before creating an active admission. Preserve the v26
closed set, all qualification and quarantine evidence, armed coordinator and
any content-addressed receipt bytes exactly; do not repair or resume v26.

V27 is the sole successor. Its guarded arm may clear a pause only inside the
same transaction that binds the new queue and arm authorities, and only when
the latest queue pause event is the atomic pathological-quarantine transition,
at least one pathological quarantine remains active, every active failed job
is quarantined, no job is leased or running, and no active or lookahead
admission exists. An ordinary operator pause, live work,
unquarantined failure or admission still rejects the transition atomically;
generic queue synchronization is unchanged. V27 must repeat the host probe,
closed set, typed canary, all ten exact qualifications and prearm chain before
the two OpenSSL quarantines and guarded arm. Resolve and admit only
`c10-openssl`, and start no more workers than its fresh allocation receipt
authorizes.

V27 subsequently passed the host probe, typed canary, all ten qualification
strata and the complete OpenSSL admission chain. It sealed 98 OpenSSL cells
before `openssl@3.5.8:linux-arm32-gcc:optimization_o3` reached the reviewed
3,600-second `generatesigs` stage ceiling after completing fresh import and
advancing through 536 of 1,120 Programs. The timeout process group was
terminated cleanly, its complete failed-attempt evidence was retained, the
retryable job returned to the queue and the coordinator paused atomically.
Preserve the v27 coordinator, 98 completed publications, two reviewed
pathological quarantines and failed attempt exactly; do not resume, requeue or
change the closed v27 authority.

V28 is the sole successor after that production timeout. It changes only the
reviewed time envelope: fresh import or official signature generation may run
for at most 10,800 seconds, the complete cell may run for at most 14,400
seconds, and a one-cell qualification chunk may run for at most 14,700
seconds. The ten-worker ceiling, four-CPU worker shape, 6 GiB/8 GiB memory
limits, validation gates, provenance chain, two exact OpenSSL quarantines and
OpenSSL-only production scope are unchanged. V28 must use a new closed set,
host probe, typed canary, all ten qualification strata and complete prearm
chain. Do not import v27 completion state into its coordinator or admit SQLite
or any later library.

V28 passed its host probe, typed canary and all ten qualification strata, but
its production coordinator was never initialized. The mandatory complete
backend gate then exposed four obsolete, byte-equivalent v24-v27 copies of the
current qualification-preflight fixture. Those copies imported the current
v28 verifier while constructing retired output paths, so 20 tests failed at
the generation boundary rather than exercising their intended assertions. The
canonical Black gate also found five tracked files requiring formatting. Do
not delete, reinterpret or reuse the v28 qualification evidence, and do not
initialize, quarantine or arm its production coordinator.

V29 is the sole successor after that release-gate failure. It removes the four
superseded fixture copies, gives the one current qualification-preflight suite
a generation-neutral filename, and applies Black's formatting-only rewrite to
the five reported files. The documented Black gate installs the locked
development group into the same sealed virtual environment, so v29 also binds
the resulting 435-file site-packages manifest in both the intent and the
closed-set materializer boundary. Its production behavior, timeout envelope,
worker limits, closed population, two exact OpenSSL quarantines and
OpenSSL-only scope are otherwise unchanged. V29 requires a new source seal,
host probe, closed set, typed canary, all ten qualification strata and complete
guarded admission chain. The complete backend, Black and control-panel gates
must pass before its production coordinator is initialized.

V29 subsequently passed every gate and admitted only `c10-openssl`. It retained
84 sealed completions and the two reviewed pathological quarantines before an
operator emergency stop interrupted two leased cells. The guarded restart
recovered those exact leases and preserved their attempts, but failed closed
before starting a worker because a host Python 3.14 update changed the sealed
standard-library tree. The coordinator remains paused with 136 OpenSSL jobs
queued and no live lease. Preserve the v29 ledger, 84 publications, interrupted
attempts, recovery events and failed restart evidence exactly. Do not refresh
its runtime pins, restart its workers or import its completion state into a new
coordinator.

V30 is the current-runtime successor after that host drift. It changes the
generation-specific authority and runtime pins, not the BSim capture semantics,
population, ten-worker ceiling, timeout envelope, cgroup limits, two exact
OpenSSL quarantines or OpenSSL-only production scope. It must repeat the
pre-seal host probe, create-only closed-set materialization, typed canary, all
ten exact qualification strata, complete backend/Black/control-panel gates and
guarded admission chain. Rerun all 220 viable OpenSSL cells under the v30
authority; do not add a bespoke completion importer merely to save the
approximately four hours represented by the retained v29 prefix. Reusable
runtime, recovery or throughput changes must be committed with regression tests
before the v30 source and runtime seals are materialized.

V31 is the terminal 100-cell continuation after the reviewed v30 cutover. It
sealed 98 OpenSSL cells and drained with two quarantined PowerPC big-endian
frame-pointer-omitted cells: GCC 12 at predecessor position 18 and GCC 13 at
position 24. Each failed twice after official Ghidra emitted the same 15
vectorless primary descriptors in `1061-libssl-lib-quic_port.o`; both attempts
had zero unexplained missing functions, and all 15 addresses are external-call
relocation sites inside `port_default_packet_handler`. Preserve the v31 ledger,
98 publications and four failed attempts. The create-only terminal population
manifest under the v31 runtime binds its final `batch.drained` event, exact
98/2 counts, ordered source cells, plan identity, failure class and error
digest. Do not requeue or modify v31.

V32 was the first exact two-cell recovery successor. Its create-only closed set
selected only the two v31 `quarantined` rows; the other 98 remained external
predecessor evidence. Before any typed canary, qualification, coordinator or
production state existed, the mandatory Black release gate found formatting
drift in `src/fidb_poc/coordinator.py` and `tests/test_coordinator.py`. Preserve
the generated v32 closed set as an unexecuted release-gate failure. Do not
initialize, arm, rewrite or reuse it.

V33 is the formatting-only successor to v32. Its omission authority and v31
continuation are otherwise unchanged: the generic one-function/100 ppm limits
remain, plus two exact exceptions, each bound to one source cell/seal, one
`quic_port` object SHA-256/MD5 and its complete 15-function name/address set.
It must pass the source/runtime seal, typed canary, OpenSSL successor
qualification, backend/Black/control-panel gates, prearm and resolution
preflight before the two production cells run. Both cells still require exact
scratch-H2 omission round-trip, independent verification and atomic
publication. Any mismatch is a new failure, not permission to expand the
exception.

V34 was the first exact six-cell Ghidra 12.2 recovery successor for the
remaining v30 OpenSSL quarantines. Its create-only closed set selected only the
six quarantined v30 rows; the 116 complete and 100 later-recovered rows remain
external evidence. Before any typed canary, qualification, coordinator or
production state existed, the mandatory Black release gate found formatting
drift in `scripts/bsim_bulk_dumpsigs.py`,
`scripts/materialize_bsim_c10_authority.py`,
`scripts/pause_bsim_successor_cutover.py` and `tests/test_bsim_c10_plan.py`.
Preserve the generated v34 closed set as an unexecuted release-gate failure.
Do not initialize, arm, rewrite or reuse it.

V35 was the formatting-only successor to v34. Its source/runtime seal, pre-seal
host probe, typed canary, complete backend/Black/control-panel gates and exact
OpenSSL qualification passed; the qualification retained 9,075 vectors through
the required H2 round trip. The virgin production coordinator then synchronized
exactly six jobs into disarmed generation one. The mandatory prearm rejected
the generated plan because `bsim_c10_preflight` still hard-coded the retired
`/opt/ghidra` and Java 21 locations while the sealed authority used Ghidra 12.2
and JDK 25. Preserve the complete v35 runtime/report roots, blocked prearm
receipt and disarmed coordinator. Do not arm, rewrite, retry or reuse them.

V36 is the prearm-contract successor to v35. It accepts an absolute Ghidra
execution root and Java home only when the Java executable remains exactly
`<java_home>/bin/java`; the existing validator still rehashes the complete
Ghidra and Java trees, their content-addressed manifests, executable digests,
versions, JVM options and every other sealed runtime identity. It reuses the
sealed Ghidra 12.2 and JDK 25 bytes but has distinct intent, generated plan,
manifest, queues, runtime/report roots, typed-canary and qualification units.
Its continuation, six-cell production population and capture semantics are
otherwise unchanged. It must pass every gate anew before those six cells run.
No v35 result, receipt, ledger or generated authority may be copied into v36.

V37 attempted to contain the v35/v36 signature-generation difference by
serializing the generation stage. Controlled repeats disproved that treatment:
untreated four-core runs, `ActiveProcessorCount=1`, and an exact one-thread
Ghidra pool all produced random extra omissions from the same frozen projects.
Preserve v37 and every repeat root as rejected experimental evidence. Do not
qualify or run its production authority.

V38 is the exact six-cell successor with the causal Ghidra 12.2 treatment. The
repository patch synchronizes only
`SettingsDBAdapterV1.initNameMaps` and
`CallingConventionDBAdapterV0.populateCache`, the two lazy cache initializers
named by the retained null-state exceptions. Its builder verifies the original
runtime, exact patch, JDK tools, patched JAR/source ZIP and complete resulting
runtime manifest. Three alternating trials from each v35/v36 frozen-project arm
converged 6/6 at the normal four-active-processor/five-thread pool boundary:
21,711 signatures, 9,075 unique vectors, exactly one admitted `ctr_update`
omission and semantic SHA-256 `51270f1a…4210b`. V38 must still pass its own
pre-seal host probe, typed canary, OpenSSL qualification, backend/Black/control
panel gates, prearm and worker-resolution gates before the six production cells
run. Never copy v35/v36/v37 execution state into v38.

V38 production completed and published the three MIPS cells but quarantined
all three ARM O3 cells after two exact attempts, leaving OpenSSL at 219/222.
The ARM failures were not an instruction-volume limit. Ghidra's `Bad
instruction count exceeded` message means that the decompiler crossed its
four-address bad-data ceiling. In these relocatable objects it followed ARM
tail branches into the non-executable `EXTERNAL` block because the ELF loader
applies `R_ARM_JUMP24` bytes without attaching call flow to undefined `NOTYPE`
symbols. Switch cases containing those branches may also remain undisassembled.
The affected functions were `default_fixup_args`, `fix_ecdh_cofactor`,
`ssl3_ctrl` and `ssl3_ctx_ctrl`; `ASN1_ITEM_get` and
`EVP_PKEY_meth_get0` use terminal `bx r3` table dispatches with the same
external-tail-call semantics but no call relocation.

Do not raise the decompiler bad-data ceiling to admit those cells. That
treatment produced hundreds of repeated artificial features with
`has_bad_data=true`. The supported correction is the fresh-BSim-import
normalization in `ghidra_fid`: disassemble exact external `R_ARM_JUMP24`
sites, apply Ghidra's `CALL_RETURN` flow override, and record every site in the
per-Program import receipt. The two indirect dispatchers are admitted only by
exact object SHA-256, function name, entry-relative offset and instruction
text. Unknown object identities receive no indirect exception. A four-object
GCC-12 canary emitted all six functions with no error records under the
original bad-data limit; two official `bsim generatesigs` runs were
byte-identical across all four output files. Any successor for the three ARM
cells must bind this implementation in a new source authority, repeat the
normal gates and import only those three quarantined cells. Preserve v38 and
its six failed ARM attempts unchanged.

Do not run ad-hoc PyGhidra diagnostics against a writable sealed execution
root. Ghidra language initialization can leave zero-byte `*.sla.lock` files in
processor language directories; those unreviewed files correctly invalidate
the complete execution-root manifest even though every manifest-listed byte is
unchanged. Use a reflinked diagnostic runtime or a read-only mount, keep user
and cache state outside it, and byte-compare a freshly materialized manifest
after every diagnostic. Never add transient lock files to successor runtime
authority. The v38 investigation removed 133 verified zero-byte locks and
restored the exact 5,325-file `b1cda806…18a85` reviewed manifest before its
failed authority tests were repeated.

V39 is the exact three-cell terminal-recovery successor to v38. Its
content-addressed terminal population records all six v38 cells, classifies
three MIPS cells as complete and three ARM O3 cells as quarantined, and selects
only the quarantined source-cell IDs. V39 carries the fresh-import ARM
external-tail normalization in its source authority and reuses the byte-exact
patched Ghidra 12.2 runtime through a separate reflinked execution root so
language lock files cannot contaminate v38 evidence. It must repeat the
source/runtime seal, pre-seal host probe, typed canary, exact OpenSSL
qualification, backend/Black/control-panel gates, prearm and full three-cell
resolution preflight before arming. Do not import the three completed v38
publications, requeue v38, or broaden v39 beyond the three terminal
quarantines.

V39 preserved all six production attempts but quarantined the three ARM cells
again before signature generation. Its fresh-import guard accepted only the
literal ARM mnemonic `b`; OpenSSL's shared `bsaes-armv7.o` instead has a valid
`R_ARM_JUMP24` at `.text+0xec4` on the conditional sibling-call instruction
`blo AES_cbc_encrypt`. The ELF relocation, single non-executable EXTERNAL
target and instruction bytes agree across all three compiler variants. A
successor must accept only ARM `b` plus the enumerated two-letter condition
codes (including assembler aliases such as `lo`/`cc` and `hs`/`cs`), while
continuing to reject `bl`, `blx`, `bx`, width suffixes and unknown mnemonics.
Preserve both failed v39 attempts per cell and bind the corrected policy as a
new source authority; do not mutate or requeue v39.

V40 was the first exact three-cell successor with the enumerated conditional
branch correction. Its source/runtime seal, host probe and create-only closed
set passed, and its materialized plan selected exactly the three v39
quarantines. Before any typed canary, qualification or production coordinator
existed, the canonical Black release gate found formatting-only drift in
`src/fidb_poc/ghidra_fid.py`. Preserve the generated v40 closed set as an
unexecuted release-gate failure; do not initialize, arm, rewrite or reuse it.

V41 is the formatting-only successor to v40. It reuses the content-addressed
v39 terminal population, selects the same three ARM source-cell IDs, imports
no completion state and changes no capture semantics. It binds policy
`fidb-bsim-arm-relocatable-external-tail-calls/v2` in a fresh source authority
and uses a separate clean reflink of the patched Ghidra 12.2 runtime. The
shared OpenSSL `bsaes-armv7.o` object has passed both fresh import and official
`bsim generatesigs` under that policy. V41 must pass every normal gate before
production. Preserve v39's terminal ledger and six failed attempts and v40's
unexecuted authority; never copy either mutable coordinator state into v41.

V42 is the pausable SQLite-through-GMP successor after OpenSSL completed across
the preserved v30, v31, v38 and v41 ledgers. Its source census remains the full
2,220-cell C10 population, but its reviewed production projection contains
exactly nine ordered 222-cell batches: SQLite, XZ, Zstandard, PCRE2, LZ4,
Gettext, nghttp2, Readline and GMP. OpenSSL is excluded as completed external
predecessor evidence; never manufacture v42 OpenSSL jobs or import mutable rows
from an older coordinator. V42 runs nine exact library qualifications plus the
separate SQLite typed-path canary before its 1,998 production jobs may arm.

V42 is also the first sealed generation with a reviewed operator pause. The
pause is available only through the isolated launcher and the exact armed v42
queue authority. It atomically stops new claims while allowing already leased
cells to publish and preserving every attempt:

```sh
env -i .venv/bin/python -I -S -B \
  -X pycache_prefix=/proc/fidb-bsim-disabled-pycache \
  scripts/bsim_isolated_cli.py \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --source-root /home/grayadmin/Projects/circl/FIDB-POC-unified/src \
  --site-packages /home/grayadmin/Projects/circl/FIDB-POC-unified/.venv/lib/python3.14/site-packages \
  --authority-queue /home/grayadmin/Projects/circl/FIDB-POC-unified/bsim/backfill-c10-fresh-v42.armed.queue.toml \
  -- bsim-queue pause \
  --project-root /home/grayadmin/Projects/circl/FIDB-POC-unified \
  --state /home/grayadmin/Projects/circl/FIDB-POC-unified/var/fidb-bsim/c10-bsim-fresh-sealed-generation-v42/coordinator.sqlite3 \
  --reason '<operator reason>'
```

Resume, requeue, disarm and runtime reconfiguration remain disabled. Treat the
pause as a durable one-way stop until a separately reviewed recovery or
successor authority exists. The queue retains `chain_batches = false`; admit
each next library explicitly only after the prior 222-cell batch drains with
successes or active cell-local quarantines.

V42 reached its first read-only typed-canary check after the complete source,
runtime and closed-set gates. The shared standard BSim resolver still required
ten production chunks whenever `continuation` was absent and rejected V42's
reviewed nine-library `production_scope` before it created a scratch
coordinator, attempt, lease, capture or signature. Preserve V42's sealed closed
set and empty operator-created typed-canary root as terminal gate-failure
evidence; never patch, retry, initialize, arm or execute V42.

V43 is the exact successor. It retains V42's 1,998 SQLite-through-GMP cells,
pause-only control, nine qualifications, explicit per-library admission and
runtime bytes. Its only semantic repair teaches the shared resolver to accept a
manifest-bound `fidb-bsim-production-scope/v1` ordered complete-library subset.
The resolver still requires the full 2,220-cell source census, exact C10 order,
222 cells per selected library, the exact complementary excluded-library list
and a matching production-cell count. The current pause command is identical
to the V42 example above with every `v42` path/generation component replaced by
`v43`; V42 pause remains disabled as a preserved failed generation. V43's
isolated SQLite typed canary passed and produced a verified scratch BSim, but
qualification initialization then rejected its nine canaries because the
legacy supervisor and ledger projection still assumed all ten source-census
libraries were production strata. The rejection occurred before a
qualification ledger or any production coordinator was created. Preserve the
V43 typed result and failed qualification invocation; never patch, retry,
initialize, arm or execute V43.

V44 is the sole successor. It keeps the same full source census, exact
SQLite-through-GMP production population, runtime bytes and pause boundary. It
extends the ordered production-scope rule through qualification supervision,
ledger projection and post-canary preflight, so all three layers independently
require the same nine libraries and 1,998 qualification jobs. V44 also uses
three breadth-first production attempt rounds. The current pause command is the
V42 example with every generation component replaced by `v44`; pauses for V42
and V43 remain disabled historical boundaries.

V44's isolated typed canary passed, followed by all nine real qualification
BSims. The qualification ledger recorded nine complete canary chunks, 1,989
planned production jobs, nine qualified strata, 4,922 vector mappings and 5,065
occurrences. The create-only terminal recorder nevertheless emitted a failed
receipt because it asserted the successor-only next-chunk identity
`qualification-production-02-sqlite`; a fresh whole-population campaign
correctly emits `production-02-sqlite`. Preserve the complete V44 runtime,
qualification ledger, canary artifacts, service invocation and failed terminal
receipt. Do not overwrite the receipt, patch or retry V44, and do not admit its
production queue.

V45 is the sole successor after that terminal-recorder failure. It is identical
to V44's reviewed 1,998-cell production scope, runtime policy, pause boundary
and three breadth-first attempt rounds, except that its versioned terminal
recorder requires the fresh-campaign identity `production-02-sqlite`. A focused
regression test must reject the former successor-only identity. The current
pause command is disabled after V45's preserved pre-arm failure. V44 joins V42
and V43 as a preserved disabled historical boundary.

V45's typed canary and all nine real qualification BSims passed, recording
4,922 vector mappings and 5,065 occurrences. Its first create-only pre-arm
receipt then blocked at `materialized-manifest-recompute`: the verifier still
required ten canary chunks even though the manifest retained the complete
ten-library/2,220-cell provenance census while admitting the reviewed
nine-library/1,998-cell production projection. Preserve the complete V45
runtime, qualification and disarmed generation-one coordinator, both blocked
pre-arm receipts, and all service evidence. Never patch, arm, retry or execute
V45.

V46 is the sole successor. Its pre-arm population gate independently requires
the full ten-library/2,220-cell provenance census and then validates canary,
production-chunk and production-cell counts against the exact manifest-bound
`production_scope`. A regression accepts the exact 9/9/1,998 projection and
rejects the stale ten-canary assertion. The current pause command is the V42
example with every generation component replaced by `v46`; pauses for V42
through V45 remain disabled preserved historical boundaries.

The canonical production failure policy distinguishes cell-local evidence from
campaign authority.  Typed canaries remain fail-closed.  Production workers
publish a partial reconciliation only when the capture's reviewed completeness
policy explicitly records `admitted-partial`; the raw `partial` label alone is
never sufficient. Production claims are ordered first by attempt number and
then by sealed cell position: Round 1 therefore exhausts untouched cells before
Round 2 retries, and Round 2 failures wait behind the remaining Round 2 work
before Round 3. Successful cells are never replayed. A deterministic cell-local
failure retains its complete attempt evidence while healthy cells continue; it
is requeued for the next round up to the reviewed three-attempt cap and is then
placed in the named `<batch-id>-failures` recovery cohort. Authority, runtime
identity, digest,
collision-index, publication-verification, host I/O and unknown failures still
pause the admission atomically.  A production library may drain with failures
only when every failed active job has one active quarantine record and the
exact complete-plus-quarantined count equals the admitted cell count; an
unquarantined failure cannot close the admission.

Future sealed generations may opt into the guarded automatic library
sequencer by pinning `src/fidb_poc/bsim_sequencer.py` in the generated worker
code identity. The supported invocation and recovery boundary are canonical in
`docs/operations/bsim-generation-runbook.md`; historical v46 remains unchanged
and must not be attached to the new command. The sequencer retains explicit
single-library admissions and `chain_batches = false`: it merely automates the
same terminal-accounting, doctor, operations, resolution, fresh-resource,
allocation-generation, atomic environment and exact worker-ordinal gates. It
stops closed on pause or any non-cell-local fault and has no resume, requeue,
repair, publication, retention or deletion authority.

V47 is the sole production successor after v46 drained SQLite and XZ. Its
authority retains the complete ten-library/2,220-cell source and provenance
census but admits exactly the still-unrun ordered suffix `zstd`, `pcre2`,
`lz4`, `gettext`, `nghttp2`, `readline`, `gmp`: seven library chunks and 1,554
production cells. OpenSSL, SQLite and XZ are excluded predecessor evidence;
never replay or import their mutable coordinator state into v47. The minimum
typed canary is the five-program `canary-06-lz4` cell, and all seven admitted
strata must qualify before arming. After the explicit first Zstd admission,
the v47 guarded sequencer may run as a durable user service with `--watch
--execute`; it preserves single-library admissions, the reviewed three-round
cell-local retry policy and fail-closed campaign faults while automatically
advancing drained libraries.

An exact function-omission exception is narrower than the ordinary bounded
partial policy. It must bind the source cell, source seal, Program input
SHA-256, Ghidra executable MD5, Program identity and eligible-function count,
plus the complete canonical function name/address set. The verifier subtracts
only that exact set before applying the ordinary count and rate ceilings to any
residual omissions. A changed cell, object, Program, function set, unexplained
error or failed H2 identity round-trip remains a failure. Never raise the
global omission limits to admit a deterministic object-local edge.

An already sealed runtime does not silently acquire a newer implementation of
this policy.  To bring a legacy armed pause into the canonical model without
discarding completed work, use a committed recovery implementation and a
canonical, content-addressed authority with
`scripts/recover_bsim_failure_batch.py`.  That transition requires the exact
queue, arm, admission and plan identities; exact state counts; zero live
leases; the exact set of all unquarantined failed jobs; their immutable cell,
position, attempt, class and error-digest evidence; and the atomic pause event.
It preserves every attempt, adds the exact failed set to the recovery cohort and
resumes in one transaction.  Any drift rolls back the whole transition.

A legacy admission may instead end at a clean successor boundary without
interrupting its live attempts.  Use a separately committed implementation and
canonical authority with `scripts/pause_bsim_successor_cutover.py`.  The
transition verifies the exact queue, arm, admission, plan, batch population,
completion floor and active-quarantine count; refuses any unquarantined
failure; and atomically pauses new claims while preserving existing lease
fences.  In-flight workers may publish normally, then observe the durable pause
before their next claim and exit.  Keep the pre- and post-policy campaigns as
distinct ledgers and artifact roots.  A later catalogue may reference both
only through an explicit per-cell provenance manifest; never import or relabel
the predecessor's completed rows as successor executions.

After the predecessor has no active leases, seal that boundary with
`scripts/snapshot_bsim_successor_population.py`.  The command is create-only
and requires the reviewed cutover receipt, the exact predecessor batch size,
the durable paused state, zero active workers, the latest authority-bound pause
event and a quarantine record for every failed cell.  It records each source
cell as predecessor-complete, predecessor-quarantined or unfinished and seals
the ordered population digest.  A successor continuation must pin that exact
manifest and digest, retain the complete source census and qualification
strata, and project only the ordered unfinished cells into its production
coordinator.  Never hand-copy a live queue count into a successor intent.

The scratch qualification ledger for a continuation contains only the strata
represented by its unfinished production cells.  It still derives those
strata from the complete sealed source census and partitions every reference
cell in each selected stratum, but runs only the single reviewed canary per
selected stratum.  For the v30-to-v31 OpenSSL continuation this is one OpenSSL
qualification canary, not a fresh SQLite-through-GMP sweep; the separate typed
path canary remains mandatory.  Production authority remains the exact 100-cell
unfinished continuation and is never expanded to the 222-cell qualification
reference partition.

If qualification initialization alone exposed a projection defect, preserve
the init-only ledger before regenerating authority with
`scripts/archive_empty_bsim_qualification.py`.  The command accepts only a
disarmed ledger with one initialization event, all chunks and jobs planned,
all qualifications pending, no vectors, no live sidecars and no execution or
preflight evidence.  It content-addresses the unchanged SQLite bytes and a
receipt below the supplied recovery root before removing only the canonical
path.  Any completed, failed, running, armed or otherwise mutated state is not
eligible and must remain a terminal generation.

The remainder of this section documents the historical C53 retained-project
capture and bespoke ledger so old evidence remains reproducible.  It is not a
production instruction for the C10 successor.

The BSim backfill authority is `bsim/backfill-c53-v1.toml`. It remains
`proposed-disarmed`, with zero production workers and no outer production
timeout. Do not reinterpret a passing small canary as permission to run the
9,750-cell C53 population.

The supported diagnostic capture entry point is
`scripts/capture_bsim_project.py`. It requires an exact C53 cell seal, verifies
the frozen safeguard receipt and population, hashes the untouched source
project, opens only a fresh deep copy, runs official `bsim generatesigs`, and
collects a separate structured Program/function inventory. Acceptance requires
exact eligible/emitted reconciliation, no vector-hash/full-vector conflicts,
verified retained input objects, a deterministic bundle reopen and an
unchanged source-project digest. Use `--h2-round-trip` for every admission
canary; it creates only a scratch file-backed H2 database, commits the export,
dumps each executable by MD5 and requires normalized semantic equality.

Ghidra requires MD5 as its executable database key and `sigs_<md5>` filename.
That field is compatibility metadata, never the evidence trust boundary. Bind
it to the independently calculated input SHA-256 and Program semantic SHA-256;
quarantine one MD5 mapped to differing SHA-256 values before any database
import.

`scripts/build_bsim_capture_catalogue.py --canary` consumes passing,
H2-qualified receipts and seals a subset catalogue with
`bsim/catalogue-v1.sql`. Without `--canary`, the builder refuses any population
other than all 9,750 frozen C53 cells. Neither command edits the FID coordinator
ledger or a live BSim database. Preserve capture receipts and failed evidence;
never repair them in place.

`scripts/plan_bsim_backfill.py` is the read-only population and capacity
materializer. Its current receipt is
`bsim/materialized-preview-c53-2026-10-08.toml`. Work is always selected by an
explicit chunk ID: at most one chunk active, no automatic next chunk, and no
implicit all-population mode. The current preview uses 11 canary chunks and 459
conservative production chunks, bounded by cell count, project bytes and
FID-attempted functions. Oversized cells are isolated. Do not treat these
bounds as time estimates; revise them only in a successor authority after
sealed canary timing and resource evidence.

The current materialization actually contains 11 canary chunks and 459
production chunks after the reviewed 32-cell cap. Initialize and inspect its
separate, disarmed work ledger only through:

```bash
.venv/bin/python scripts/bsim_work.py init \
  var/fidb-bsim/c53-bsim-backfill-v1.sqlite3 \
  var/diagnostics/c53-bsim-materialized-work-plan-20261008-v8.json
.venv/bin/python scripts/bsim_work.py status \
  var/fidb-bsim/c53-bsim-backfill-v1.sqlite3
```

The runner requires an explicit chunk, output root, timeout and `--execute`.
Disarmed execution is limited to an explicitly allowed canary, and every
canary requires H2 round-trip. Production execution additionally requires a
passing hardware-worker-resolution receipt; a bare worker count is rejected.
The ledger enforces one running chunk, records every terminal job, fails a
running chunk on runner exceptions and never advances to another chunk. The
first five-cell runner canary completed 5/5, removed all copied work trees and
left all other 469 chunks planned.

The 2,046 older C10 cells that lack a timing-span policy are not silently
inferred at execution time. They are exact-matched through
`bsim/c10-analysis-policy-bridge-v1.json`, which binds the source cell, cell
seal, LanguageID, CompilerSpecID and reviewed default policy. This is an
explicit compatibility admission, not retrospective proof of the historical
timing metadata, and the production plan remains disarmed.

The initial zlib result is recorded in
`bsim/canary-zlib-x86-64-gcc13-o2-2026-10-08.toml`. Raw XML bytes differ across
copies because Ghidra records the copy-specific repository URL, while the
canonical semantic digest is stable. Compare semantic identity for
repeatability, but retain and hash every raw XML representation.

Worker scaling is workload-specific. The single-Program fmt cohort selects 10
workers for efficiency, and the exact 26-Program libssh2 proxy selects 32. The
1,100-plus-Program OpenSSL cohort rejects 32: 10 workers passed 32/32 cells,
whereas 32 workers passed only 6/32 because the remaining cells lost the same
two AVX-512 signatures to Ghidra's fixed 30-second per-function timeout. The
28-worker arm was stopped to return the workstation and is censored, not a
result. `bsim/worker-scaling-large-openssl-v1.toml` therefore caps that exact
class at 10. Never apply the libssh2 32-worker result to OpenSSL/GMP or a mixed
chunk. Until a successor plan implements digest-bound workload dispatch,
unknown and mixed classes remain blocked rather than silently selecting a
worker count.

Production remains blocked until the planned small/median/p95 lane set, format
and policy boundaries, known repeatability tails, wall time, peak memory and
free-space watermarks are reviewed in a successor authority.
