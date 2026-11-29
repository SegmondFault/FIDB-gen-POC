# Local RELIC posting status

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
