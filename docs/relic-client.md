# RELIClient integration

FIDB-gen invokes the standalone Rust `relic-client` through:

```sh
fidb-poc relic [wrapper options] <relic-client command>
```

The wrapper selects this checkout's `relic-client.toml`, runs the client from
the project root, and returns its exit status. RELIClient calls the
`fidb-relic-posting provider` JSON-lines interface to read and update
`var/relic-publications.sqlite3`; it does not know or modify the database
schema directly.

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

`RELIC_ACCESS_TOKEN` remains an optional override for automation. Without it,
the client signs a single-use server challenge and keeps the resulting token
in memory only.

The config may select another backend, but the command backend is the normal
FIDB-gen integration. Local state remains advisory: RELIC's authenticated
submission endpoint is authoritative. A staged upload is not `posted` until
the server reports it as admitted.
