# RELIC migration bridge

`fidb-relic-manifest` translates one sealed FIDB-POC binary into the unsigned
JSON accepted by RELIC's client-side signer. This bridge belongs to
FIDB-POC-unified; it is intentionally not part of the RELIC repository or its
public ingestion API.

The caller supplies the exact binary, FIDBF and analyst-produced function JSONL
for that binary. The bridge binds diagnostic rows to the selected binary
SHA-256, binds retained-ledger rows to one exact Ghidra program path, hashes the
exact binary and FIDBF bytes, and derives stable UUIDs without reading or
modifying the coordinator ledger.

The bridge accepts both the one-program diagnostic export and the retained
`fid-signatures` ledger. For a ledger it selects the program by exact Ghidra
`domain_path`; if the binary basename is not unique, pass `--domain-path`
explicitly. It refuses to guess.

It does not connect to PostgreSQL, upload an object, or read a private key.
Signing is a separate action on the analyst's machine. Only the signed manifest,
public identity and staged object are sent to RELIC.

Use the first two deliberately selected legacy cells as canaries. Do not treat
cell position as permission to migrate the full corpus, and do not run a FIDBF
through the bridge unless its per-binary function columns have been supplied.

```sh
uv run fidb-relic-manifest \
  --cell-seal path/to/cell-seal.json \
  --binary path/to/program.o \
  --functions path/to/program-functions.jsonl \
  --fidbf path/to/program.fidbf \
  --analyst-user-id 744ab74c-f1d6-421a-a417-6030ef9e8606 \
  --storage-path objects/program.fidbf \
  --output program.relic-unsigned.json
```

The migration output contains no credential, password, passphrase or private
key. Review it before signing.

## Local posting status

`fidb-relic-posting` maintains the ignored gray-area sidecar
`var/relic-publications.sqlite3`. It does not modify the coordinator ledger or
the sealed evidence. The sidecar records each submission attempt separately,
so an analyst may deliberately submit the same content with different source
or provenance without the local tooling suppressing it.

Initialise or inspect it with:

```sh
uv run fidb-relic-posting init
uv run fidb-relic-posting status
```

Record the API receipt at staging, retain the returned
`local_publication_id`, then update that same attempt after admission:

```sh
uv run fidb-relic-posting record \
  --object-type fidbf \
  --sha256 <object-sha256> \
  --server https://relic.example \
  --submission-id <submission-id> \
  --state staged

uv run fidb-relic-posting record \
  --local-publication-id <local-publication-id> \
  --object-type fidbf \
  --sha256 <object-sha256> \
  --server https://relic.example \
  --remote-object-id <remote-object-id> \
  --integrity-id <integrity-id> \
  --state admitted
```

The `relic_posting_status` view exposes `posted = 1` only after confirmed
admission (and retains it for a later revocation). `active = 1` means the latest
known state is admitted. This database describes submissions made from this
checkout; it is not a complete inventory of submissions made by other
analysts.
