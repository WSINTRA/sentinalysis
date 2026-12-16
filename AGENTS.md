# AGENTS.md - Sentinel v2 development guidelines

## Project

Sentinel v2 is a cargo workspace with two binaries, plus a key tool:

- `sentinel --hub`: gRPC ingestion (tonic), API-key auth, Postgres storage
  (sqlx), retention, and the optional app-telemetry read API and dashboard
  (actix, loopback behind nginx).
- `sentinel --daemon`: tails local logs, parses, filters, classifies, and
  forwards entries, host metrics and Docker logs to the hub; optionally runs
  the loopback beacon route for app telemetry. No local database.
- `sentiread`: standalone telemetry read service. Reads the same Postgres
  (intended: a read-only role) and serves the per-app read API: a
  `read:telemetry` key sees exactly the apps on its key row, empty = none.
  Never writes, never ingests.
- `hub-key`: create, list and revoke API keys.

`sentinel-auth` holds the API-key authentication both HTTP/gRPC surfaces
share (key format, argon2 verify, cache, rate limit, `Principal`).

README.md is the overview, ARCHITECTURE.md the walkthrough, DEPLOY.md and
RUNBOOK.md the install. v1 was removed (see README.md).

## Build and test

protoc 3.15 or newer is needed by `build.rs` (set `PROTOC` if it is not on
the path).

```bash
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
cargo build --release
```

All three must pass before every commit; CI runs the same plus `cargo audit`.
The Postgres tests (`crates/sentinel/tests/telemetry_pg.rs`,
`tests/retention_pg.rs`, `tests/keys_pg.rs`, `crates/sentiread/tests/read_pg.rs`)
run only with `SENTINEL_TEST_DATABASE_URL` set to a disposable database.
Four tailer tests are ignored on macOS.

## Layout

```
migrations/                Postgres schema (sqlx, applied by the hub on start); shared
crates/sentinel/
  proto/sentinel.proto     gRPC contract (codegen via build.rs into hub::pb)
  src/main.rs              CLI: --hub / --daemon / hub-key
  src/config.rs            config types, defaults and validation
  src/error.rs             SentinelError (thiserror)
  src/wire.rs              protocol limits both roles share
  src/net.rs               loopback / Tailscale address checks
  src/log_scanner/         tailer, parsers, filter, classifier, pipeline
  src/telemetry/           pure app-telemetry rules: app name, envelope, UA, visitor hash
  src/hub/                 grpc, validate, retention, keys_cli, http + dashboard
  src/daemon/              hub client, host logs, metrics, Docker logs, beacon route
  src/db/                  pool, models, repositories
  tests/                   integration tests (beacon route, HTTP, proto, TLS, Postgres)
crates/sentinel-auth/
  src/lib.rs               API-key auth: format, argon2, cache, limiter, Principal, KeyStore
crates/sentiread/
  src/main.rs              binary: config, DB pool, server start
  src/config.rs            bind config + loopback guard
  src/http.rs              per-app read API (apps, insights, status)
  src/store.rs             read-only KeyStore over api_keys
  tests/                   scoping tests (HTTP fakes, Postgres)
deploy/                    systemd units and env examples
```

## Rules

- Separation of concerns: `log_scanner/` only tails, parses, filters and
  classifies. The hub validates and bounds input but never parses or
  classifies. `db/` only persists. Rules both roles share live outside
  `hub/` and `daemon/` (`telemetry/`, `wire.rs`, `net.rs`); the daemon and
  config import nothing from `hub` except the generated `hub::pb`.
- `sentiread` reuses the hub crate's telemetry SQL and query types but
  never writes and never ingests; authentication comes from
  `sentinel-auth`, never re-implemented.
- Depend on traits at boundaries (`LogParser`, `TelemetrySink`), and keep
  transport types (`tonic::Status`) at the edge that speaks the transport.
- Errors: `Result<T, SentinelError>` for fallible operations; no `unwrap()`
  in production code; log errors with context, never ignore them silently.
- Document public items with `///`. Lines at most 100 characters.
- Tests: unit tests in a `#[cfg(test)]` module at the bottom of each file,
  `rstest` for tables, `proptest` for parsers, fakes for DB, network and
  files. Names say the case: `test_<what>_<condition>_<result>`.
- Async: tokio throughout; `spawn_blocking` for blocking work.
- Commits: one logical change each, in the style
  `refactor(v2): ...`, `feat(v2): ...`, `docs(v2): ...`.

## Security

- Never log secrets, credentials, visitor addresses or user agents.
- The API key is the identity: the `api_keys` row carries the trusted
  `agent_id`, `hostname`, permissions and telemetry apps. Never add identity
  fields to the wire protocol.
- Raw API keys are printed once at creation and stored only as an argon2
  hash plus the public `key_id` lookup prefix.
- Validate all external input (config, gRPC, HTTP, beacons) and reject
  explicitly; Postgres `CHECK` constraints back the Rust checks.
- Bind to loopback by default. A non-loopback bind needs TLS (Tailscale
  addresses are allowed with a warning); daemons send keys only over TLS,
  loopback or Tailscale.
