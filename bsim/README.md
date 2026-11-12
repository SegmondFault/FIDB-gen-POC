# BSim evidence authorities

This directory contains reviewed inputs for disarmed BSim evidence work.  It
does not authorize queue, production database or retention state changes.

The reviewed create-only C10 successor intent is
`backfill-c10-fresh-v20.intent.toml`.  The prior `v1`-`v19` intents and generated
artifacts are retained as superseded or historical qualification evidence and
must not be overwritten or silently reused.  V12 was materialized but never
initialized, qualified, armed or executed; its inherited catalogue-builder pin
did not match the current reviewed implementation, so its closed set remains
preserved as superseded evidence.  V13 was materialized and reached its first
typed systemd invocation, but systemd 261 omitted the unset `ExecStartPost`
complex-array property from `systemctl show` output.  The strict parser treated
that serialization omission as a missing required property and stopped before
creating any typed coordinator, admission, result or publication; the
production coordinator and production root remained absent.  Preserve the v13
closed set and its complete unit status and journal as failure evidence.  Its
five empty mode-0700 directories are reusable bootstrap state rather than a
result, but leave that audited pre-write boundary untouched.  Never retry,
overwrite, clean up or repair v13 in place.

V14 corrected that systemd-property parser and reached the isolated scratch
coordinator, admission, allocation and first typed SQLite job.  The fresh
capture child then failed before creating capture output because a truly fresh
isolated process had not yet imported the standard-library `sqlite3` extension,
while runtime validation already required the exact pinned `libsqlite3` mapping
to be present.  The scratch ledger atomically retained one failed job and
paused; no typed result, production coordinator/root, qualification ledger/root
or scheduled report was created.  Preserve the complete v14 closed set, typed
root, installed failed unit state and journal.  Never reset, retry, overwrite,
clean up or repair v14 in place.

V15 fixed the fresh-child SQLite bootstrap and its capture driver completed
successfully.  The retained `capture-result.json` has `status = pass` and
SHA-256
`dc41606e733646dada718a42f2fdf66040f67be49de5a8fdaa1f3387dcb103d1`,
but independent verification failed after capture because its external-path
allowlist did not include the plan-pinned native runtime libraries.  The first
reported path was `/usr/lib/libpython3.14.so.1.0`.  The typed unit exited 1 and
the isolated scratch coordinator atomically retained one failed job and paused;
no typed result, qualification ledger/root, production coordinator/root or
scheduled report was created.  Preserve the complete v15 closed set, typed
root, passing producer evidence, verifier failure, installed unit state and
journal.  Never reset, retry, overwrite, clean up or repair v15 in place.

V16 repaired that verifier boundary and its application result passed (SHA-256
`9d46fcc68443f62613eee1ff1b7b9b461d1d67cb8f18247abc2207f03eed8891`),
but systemd v261 garbage-collected the successful static unit immediately under
`CollectMode=inactive`.  Post-run `show` therefore retained only
`ActiveState=inactive`; `Result`, `ExecMainCode`, `ExecMainStatus` and
`InvocationID` had been cleared.  The canonical journal for invocation
`7a70e5cb271940aabf05937ee56fc487` contains no `SERVICE_RESULT`, `EXIT_CODE` or
`EXIT_STATUS`, and `JOB_RESULT=done` proves only completion of the start job.
Neither inactive/nonfailed state nor Type=exec's clean signal handling proves
the literal success/exited/0 gate.  V16 is terminal: preserve its complete
result, runtime and journal evidence, and do not retry or initialize
qualifications.

V17's typed canary passed and its create-only `terminal-evidence.json` retained
the literal `success`/`exited`/`0` tuple for invocation
`c5b99f6875444a8e8902385b8bbe9b73`.  Its first OpenSSL qualification then
failed before Ghidra started because the direct qualification wrapper did not
provide the worker cgroup-evidence arguments required by the sealed capture
path.  The qualification ledger atomically retained one failed job and paused;
no qualification or production vector was published.  V17 is terminal:
preserve its typed result, terminal receipt, qualification ledger, failed
attempt log and capture-registry evidence, and do not retry, reset or repair it
in place.

V18's typed canary and all ten qualifications passed, but prearm rejected the
canonical string `exact_identity` because the checker expected a dictionary.
V19 corrected that mismatch, passed its own typed canary and all ten fresh
qualifications, and synced the production coordinator disarmed at generation
one.  Its prearm then stopped because the checker demanded a top-level
`vector_hash_collision_count` field that the passing independent-verification
v1 schema never emits.  Collision rejection already occurs inside that
verifier, and the retained capture and cell-seal relationships record the zero
collision result.  V19 remained disarmed with 2,220 queued jobs, no arm or
admission receipt, and no production attempt.  Preserve both generations and
do not retry or repair them in place.

The current v20 intent is immutable review input and never stores leases,
attempts or completion state.  The supported materializer derives a
digest-bound v20 plan, an exact 2,220-cell sealed-object manifest, a disarmed
ten-library FID coordinator queue, its immutable armed successor queue, and its
isolated one-cell typed-canary queue at new v20 paths.  In addition to the typed
unit's durable terminal receipt, the plan pins a separate reviewed qualification
unit and create-only `ExecStopPost` recorder.  One fixed qualification-worker
runtime-evidence document proves the service boundary; all ten capture results
and `qualification-terminal-evidence.json` must bind that same exact systemd
invocation, reviewed unit bytes, limits and literal
`success`/`exited`/`0` tuple before prearm.
It refuses the candidate state and accepts only the explicit
`user-approved-awaiting-gates` review state.  Its
capture source is the ordered SHA-256 object inventory in each selected cell
seal.  Retained Ghidra projects are optional semantic comparison evidence only.
The successor uses the shared coordinator state machine and a typed BSim
resolver/worker; the older BSim SQLite schemas and supervisors are retained
only for historical C53 and superseded C10 qualification evidence and are not
the successor runtime path.

This successor is enabled only behind the guarded production lifecycle.  The
generated queue is disarmed and no work may start until all ten exact-path
canaries pass, the source pins still match, and the explicit prearm and first
library admission receipts are issued.  The guarded prearm, exact
queue/no-chain admission, global
allocation-generation cap, atomic failure/expiry stop, success-only drain and
closed runtime/code verification paths remain mandatory.  The exact sealed-object
inventory is the sole source authority.  Retained-project captures,
representative scratch canaries, worker measurements and ledgers cannot
substitute for the exact v20 qualification or authorize execution.

The v6 qualification stopped after the fresh-object entrypoint applied an
obsolete complete-only status check to otherwise valid partial evidence.  The
v7 OpenSSL capture passed the full generator, reconciliation, H2 and bundle
gates, then its outer wrapper conflated all imported Programs with only the
Programs that emitted signatures.  Both runtimes, results and logs remain
historical failure evidence.  The v8 authority qualified eight strata before
Readline exposed eight exact executable-MD5 aliases among 43 imported object
occurrences; its wrapper incorrectly compared the 35 canonical Programs to all
43 occurrences.  The v9 successor proved the corrected entrypoint and wrapper
across nine exact library strata before an operator-requested pause preserved
the partial GMP attempt.  V10 then qualified all ten exact library strata while
remaining deliberately disarmed.  V11 introduced the create-only guarded
coordinator namespace but was never qualified or executed.  V12 added the
sealed runtime and typed-canary boundary, then was superseded before execution
by its stale inherited catalogue-builder pin.  V13 closed the direct-file
aliases but stopped at the systemd-property serialization boundary described
above, before its scratch coordinator existed.  V14 fixed that boundary: its
systemctl parser normalizes only a wholly absent optional `ExecStartPost`
to the empty value that systemd 261 represents by omission.  It preserves the
order of repeated `ExecStartPre`, `ExecStart` and `ExecStartPost` records and
still rejects missing required scalar properties, duplicate scalar properties,
and every non-empty post-start command.  Its first typed job then stopped at the
fresh-child `libsqlite3` bootstrap boundary described above.  V15 explicitly
imports stdlib `sqlite3` only after the exact native-library authority and
sealed Python import-tree bytes have been verified, then still requires
`/proc/self/maps` to contain the exact plan-pinned resolved `libpython`,
`libsqlite3` and `libcrypto` paths.  Import failure, unreadable or deleted maps,
or a missing pinned mapping fails closed.  Its typed capture then passed, but
the independent verifier rejected the first plan-pinned native-library path as
external, as recorded above.  V16 extended that verifier admission boundary only
to the exact plan-pinned four native libraries, three host tools and installed
byte-identical unit fragment that the verifier must reopen; file identity,
digest and authoritative runtime/unit comparisons remain mandatory.  Its
application passed, but the absent durable kernel exit tuple made the terminal
gate unprovable.  V17 retained the verifier repair and added the create-only
typed `ExecStopPost` receipt boundary.  Its typed canary passed, but the direct
qualification wrapper omitted required worker cgroup evidence and the first
OpenSSL job failed before Ghidra.  V18 added the systemd qualification boundary;
its typed canary and all ten qualifications passed, but its prearm verifier
incorrectly required the canonical string `exact_identity` to be a dictionary.
Prearm stopped before arming, leaving generation one disarmed with 2,220 queued
jobs and no worker attempts.  V18 is terminal and must not be retried or edited.
V19 corrected the descriptor type assertion, passed the typed and qualification
gates, then stopped at the independent-verification schema mismatch described
above.  V20 removes only that nonexistent-field requirement while retaining the
verifier's pass status, canonical relationship hashes, program-count check,
capture collision check and cell-seal collision relationship.  It retains the
plan-pinned qualification service, one shared invocation-bound systemd runtime
receipt and a durable qualification `ExecStopPost` receipt.  Its new namespace
requires its own typed canary and ten exact library qualifications.  A
vectorless primary function descriptor is an explicit function omission, not a
vector.  Admission permits at most one such omission
per asset and at most 100 parts per million of statically eligible functions,
requires zero unexplained errors and zero vector-hash conflicts, and requires
scratch-H2 dump/restore to preserve the exact omission identity.  The known
OpenSSL MIPS O0 p95 canary has one reproducible omitted function among 21,712
eligible functions; any broader loss remains quarantine evidence.
An authority may additionally name a deterministic exception only by binding
the exact source-cell identity and cell-seal SHA-256, exact input SHA-256 and
Ghidra executable MD5, Program path/name/language/compiler identity, eligible
function count, and the complete sorted `(name, address)` omission set. Those
functions are subtracted before applying the ordinary one-function/100 ppm
ceiling, so any additional omission still fails closed. The exception remains
subject to zero unexplained errors and exact scratch-H2 omission round-trip;
neither a route-wide nor a count-only exception is admissible.

- `backfill-c53-v1.toml` fixes the initial C53 population, BSim profile,
  admission gates and storage boundary.
- `backfill-c10-fresh-v20.intent.toml` declares the reviewed create-only fresh
  sealed-object C10 successor, conservative resource policy, ten-library order
  and explicit no-auto-chain boundary.  Its review state records the approved
  bounded omission policy; materialization does not arm it.
- `catalogue-v1.sql` defines an immutable SQLite catalogue for asset metadata,
  provenance and portable evidence.  Full vectors remain in official Ghidra
  signature bundles.
- `database-generation-v1.sql` defines a separate immutable sidecar for each
  later H2 canary or PostgreSQL query-index generation.  The query backend is
  rebuildable and is not primary evidence.
- `canary-zlib-x86-64-gcc13-o2-2026-10-08.toml` records the first exact-cell,
  repeat-export, H2-round-trip and immutable-catalogue implementation canary.
- `materialized-preview-c53-2026-10-08.toml` binds the read-only 9,750-cell
  inventory and its bounded, explicit-chunk schedule.  It is not execution
  authority.
- `work-ledger-v1.sql` defines the separate mutable chunk/job ledger used by
  the digest-bound runner.  It remains disarmed and never auto-advances.
- `c10-analysis-policy-bridge-v1.json` exact-matches the 2,046 older C10 cells
  without sealed timing-policy fields to the reviewed default policy.  It is
  explicit compatibility evidence, not reconstructed historical timing.
- `concurrency-canary-openssl-large-2026-10-08.toml` records a historical
  retained-project large-cell worker test: 10 workers passed 32/32 cells,
  32 workers were rejected after 26/32 cells lost two signatures to Ghidra's
  fixed function timeout, and the 28-worker arm was censored without
  interpretation.  It does not qualify fresh sealed-object import.
- `worker-scaling-v1.toml`, `worker-scaling-medium-v1.toml` and
  `worker-scaling-large-openssl-v1.toml` keep the measured worker choices
  workload-specific: 10 for single-Program startup-bound cells, 32 for the
  exact 26-Program libssh2 proxy, and 10 for 1,100-plus-Program OpenSSL cells.
- [`docs/architecture/bsim-production.md`](../docs/architecture/bsim-production.md)
  is the rubric, pipeline, database and retention proposal.

The historical retained-project plan remains `proposed-disarmed` with
`production_workers = 0`, and BSim alone does not make a successful attempt
eligible for pruning.  Its passing small, medium and large-OpenSSL diagnostics
do not qualify the fresh successor.  Fresh sealed-object canaries, workload
dispatch, unknown/other-large fallback behavior and measured resource envelopes
must be reviewed together with the durable execution fences above before any
production block is admitted.  Enabling the v20 command path does not arm the
generated queue or admit a library by itself.
