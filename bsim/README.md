# BSim evidence authorities

This directory contains reviewed inputs for disarmed BSim evidence work.  It
does not authorize queue, production database or retention state changes.

The reviewed create-only C10 successor intent is
`backfill-c10-fresh-v13.intent.toml`.  The prior `v1`-`v12` intents and generated
artifacts are retained as superseded or historical qualification evidence and
must not be overwritten or silently reused.  V12 was materialized but never
initialized, qualified, armed or executed; its inherited catalogue-builder pin
did not match the current reviewed implementation, so its closed set remains
preserved as superseded evidence.  The current intent is immutable review input
and never stores leases, attempts or completion state.  The supported
materializer derives a digest-bound v13 plan, an exact 2,220-cell sealed-object
manifest, a disarmed ten-library FID coordinator queue, its immutable armed
successor queue, and its isolated one-cell typed-canary queue at new v13 paths.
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
substitute for the exact v13 qualification or authorize execution.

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
by its stale inherited catalogue-builder pin.  The fresh v13 namespace retains
the same scientific rules and requires its own typed canary plus ten exact
library qualifications because it pins the production-enabled coordinator,
deterministic arm receipt, guarded sync, recovery disarm and clean multi-worker
drain implementation.  A vectorless
primary function descriptor is an explicit
function omission, not a vector.  Admission permits at most one such omission
per asset and at most 100 parts per million of statically eligible functions,
requires zero unexplained errors and zero vector-hash conflicts, and requires
scratch-H2 dump/restore to preserve the exact omission identity.  The known
OpenSSL MIPS O0 p95 canary has one reproducible omitted function among 21,712
eligible functions; any broader loss remains quarantine evidence.

- `backfill-c53-v1.toml` fixes the initial C53 population, BSim profile,
  admission gates and storage boundary.
- `backfill-c10-fresh-v13.intent.toml` declares the reviewed create-only fresh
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
production block is admitted.  Enabling the v13 command path does not arm the
generated queue or admit a library by itself.
