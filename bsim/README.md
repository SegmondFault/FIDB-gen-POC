# BSim evidence authorities

This directory contains reviewed inputs for disarmed BSim evidence work.  It
does not authorize queue, production database or retention state changes.

The C10 successor begins with `backfill-c10-fresh-v1.intent.toml`.  The intent
is human-reviewed and never stores leases, attempts or completion state.  The
supported materializer derives a digest-bound v2 plan, an exact 2,220-cell
sealed-object manifest, and a disarmed ten-library FID coordinator queue.  Its
capture source is the ordered SHA-256 object inventory in each selected cell
seal.  Retained Ghidra projects are optional semantic comparison evidence only.
The successor uses the shared coordinator state machine and a typed BSim
resolver/worker; the older BSim SQLite schemas and supervisors are retained
only for historical C53 evidence and are not the successor runtime path.

This successor is a qualification implementation, not an enabled production
system.  All forward production execution commands remain disabled until the
digest-bound prearm receipt, durable exact queue/no-chain admission binding,
global allocation-generation cap fence, atomic failure/expiry stop,
success-only drain, and closed runtime/code identity with independent
verification are implemented and qualified together.  The exact sealed-object
inventory is the sole source authority.  Retained-project captures, canaries,
worker measurements and ledgers are historical, non-qualifying evidence; they
cannot substitute for fresh-import qualification or authorize execution.

- `backfill-c53-v1.toml` fixes the initial C53 population, BSim profile,
  admission gates and storage boundary.
- `backfill-c10-fresh-v1.intent.toml` declares the fresh sealed-object C10
  generation, conservative resource policy, ten-library order and explicit
  no-auto-chain boundary.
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
production command can be enabled.
