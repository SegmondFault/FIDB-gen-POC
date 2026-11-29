# RELIClient integration

FIDB-gen invokes the standalone Rust `relic-client` through:

```sh
fidb-poc relic [wrapper options] <relic-client command>
```

Both programs remain independently usable. Normal FIDB-gen commands do not
require RELIClient, and RELIClient can use its own SQLite or JSONL backend
without FIDB-gen. The wrapper and command-provider protocol are the optional
join between them.

The wrapper selects this checkout's `relic-client.toml`, runs the client from
the project root, and returns its exit status. RELIClient calls the
`fidb-relic-posting provider` JSON-lines interface to read and update
`var/relic-publications.sqlite3`; it does not know or modify the database
schema directly.

The command provider also exposes a read-only inventory of the configured
artifact roots.  Corpus inventory and publication batches are intentionally
separate: discovering an FIDBF locally never makes it eligible for upload.
Only an explicitly registered, completely hashed batch crosses that boundary.

Initial setup:

```sh
cp relic-client.toml.example relic-client.toml
# Set the server URL and local Ed25519 key paths. Keep bearer tokens and
# passphrases out of this file.
export RELIC_CLIENT_BIN=/path/to/relic-client

uv run fidb-poc relic init
uv run fidb-poc relic login
uv run fidb-poc relic status
uv run fidb-poc relic check --object-type bsim --sha256 "$SHA256"
uv run fidb-poc relic sync
uv run fidb-poc relic proof --integrity-id 42
```

## Batch identities

Three identifiers have distinct jobs and must not be conflated:

- A **local publication batch** is the analyst's complete, ordered set of
  artifacts selected for one publication run. FIDB-gen owns this authority.
- A RELIC **submission ID** tracks one object admission request and its
  receipt. RELIC owns this identity.
- `catalogue.batch.batch_id` names the source/binary analysis batch admitted
  as part of one signed FIDBF manifest. It is dataset metadata, not the local
  publication envelope.

Register the complete local batch before uploading anything. Registration
hashes every named regular file and fails without creating a ready batch if
one file is absent, is a symlink, or does not match its declared SHA-256:

```sh
FIDBF_SHA256="$(sha256sum program.fidbf | cut -d' ' -f1)"
BSIM_SHA256="$(sha256sum program.bsim.json | cut -d' ' -f1)"

uv run fidb-relic-posting batch-register \
  --server https://relic.example \
  --label demo-01 \
  --member "fidbf:${FIDBF_SHA256}:program.fidbf" \
  --member "bsim:${BSIM_SHA256}:program.bsim.json"
```

The command returns `local_batch_id`. Pass that UUID to every integrated
submission. `fidb-poc relic` refuses unbatched submissions, and RELIClient
checks that the object type and digest are declared members before contacting
the API:

```sh
uv run fidb-poc relic batches
uv run fidb-poc relic batch-members "$LOCAL_BATCH_ID"
```

The local batch becomes `admitted` only when every member is admitted. A
rejected member makes the batch rejected; a partially submitted batch remains
`uploading`. Historical version-1 receipts remain unbatched rather than being
silently assigned to a new authority.

## Atomic FIDBF admission transaction

One unsigned manifest produced by `fidb-relic-manifest` describes one signed
FIDBF admission transaction: one source snapshot, one catalogue batch, one
binary, its FIDBF and its function rows. Sign that manifest locally with
RELIC's canonical signer, then let RELIClient stream the object and submit the
signed manifest:

```sh
relic-sign-fidbf \
  --manifest program.relic-unsigned.json \
  --fidbf-object program.fidbf \
  --analyst-key "$ANALYST_KEY" \
  --analyst-key-passphrase-file "$ANALYST_KEY_PASS" \
  --canonical-storage-path \
  --output program.relic-signed.json

uv run fidb-poc relic submit-fidbf \
  --local-batch-id "$LOCAL_BATCH_ID" \
  --signed-manifest program.relic-signed.json \
  --object program.fidbf

uv run fidb-poc relic sync
```

RELIClient verifies the local object SHA-256 before uploading. RELIC admits
the source, batch, binary, FIDBF, functions and integrity entry in one database
transaction only after its worker verifies all three analyst signatures. The
local publication ledger remains `staged` until `sync` observes `admitted`.

The server currently admits each FIDBF or BSim submission separately. A local
publication batch therefore provides completeness gating, grouping and
aggregate status; it does not make several independent RELIC submissions one
server-side transaction. A future all-or-nothing multi-object admission would
require a signed batch-manifest endpoint in RELIC itself.

## Viewer retrieval

Point `--config` at a viewer identity to exercise the same public catalogue
without any PostgreSQL login:

```sh
uv run fidb-poc relic --config /path/to/viewer.toml me
uv run fidb-poc relic --config /path/to/viewer.toml catalogue batches --limit 100
uv run fidb-poc relic --config /path/to/viewer.toml catalogue binaries \
  --filter batch_id="$BATCH_ID"
uv run fidb-poc relic --config /path/to/viewer.toml get fidbf "$FIDBF_ID"
uv run fidb-poc relic --config /path/to/viewer.toml download-fidbf "$FIDBF_ID" \
  --output "$FIDBF_ID.fidbf"
```

The download command streams to a temporary file, checks both catalogue
digests, and only renames it into place after verification. It refuses to
overwrite an existing output. Lists are cursor-paged; use the last primary key
as `--after` for the next page.

`RELIC_ACCESS_TOKEN` remains an optional override for automation. Without it,
the client signs a single-use server challenge and keeps the resulting token
in memory only.

The config may select another backend, but the command backend is the normal
FIDB-gen integration. Local state remains advisory: RELIC's authenticated
submission endpoint is authoritative. A staged upload is not `posted` until
the server reports it as admitted.
The interactive client keeps three inventories distinct:

- the read-only local artifact corpus discovered beneath configured
  `--inventory-root` directories;
- complete, hash-checked local publication batches explicitly registered by
  the producer; and
- the live RELIC catalogue queried through every cursor page.

Discovery never makes a file upload-ready. This preserves the explicit batch
boundary while still showing the thousands of produced local artifacts that
have not yet been selected for publication.

## Sealed corpus campaign

`fidb-relic-campaign` is the resumable bridge from a sealed aggregate export to
RELIC.  It never edits the coordinator ledger or the export index, and it does
not call PostgreSQL.  Each aggregate FIDBF is registered as its own complete
local publication batch, translated from its cell seal and retained function
ledger, signed on the analyst host, and submitted through RELIClient:

```sh
uv run fidb-relic-campaign plan \
  --project-root . \
  --client-config "$HOME/.config/relic/clients/segmond_fault.toml"

uv run fidb-relic-campaign run \
  --project-root . \
  --client-config "$HOME/.config/relic/clients/segmond_fault.toml" \
  --analyst-user-id "$ANALYST_USER_ID"
```

The local batch UUID is deterministic from the sealed FIDBF SHA-256.  A restart
therefore resumes an existing `ready` or `uploading` batch and skips admitted
content.  Admission receipts remain in `var/relic-publications.sqlite3` and
campaign events in `var/relic-campaign/events.jsonl`; both paths are ignored
operational state.  Temporary unsigned and signed manifests are mode-restricted
and removed after submission.

A cell with a missing or ambiguous retained FID signature ledger is quarantined
with its exact reason.  The campaign never invents function rows or weakens the
cell-seal, object-digest, signature, batch-membership or admission checks.  Use
`--limit` for a representative continuation canary before starting the full
campaign, and `--start-after` to narrow an operator-reviewed range.
