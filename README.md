# Sentinel v2

A stripped-back rebuild of Sentinel: a deployable **hub** and a **daemon** that
reports to it. Nothing is reported unless a daemon is running.

> v1 (TUI, REST API, React dashboard, separate agent) was removed from this
> repository. It lives in git history: `2b10905` is the last commit that has
> it (v2 was then in `version2/`).

```
 daemon (per server)                          hub (central)
 tail -> parse -> filter -> classify   gRPC   auth (API key) -> validate -> Postgres
 + host metrics + Docker logs        ------>  retention
```

- **Hub** (`--hub`): gRPC ingestion, API-key auth, Postgres storage, daily
  retention. Passive. Its only web side is the optional app-telemetry read
  API and dashboard (`hub.http`, loopback behind nginx).
- **Daemon** (`--daemon`): tails local logs (nginx access, auth.log), parses,
  filters noise, classifies threats, and forwards structured entries, system
  metrics and Docker container logs. No local database.
- **App telemetry** (optional): the daemon's loopback beacon route takes
  anonymous beacons from a web app on its server (proxied by nginx), drops the
  visitor's address and user agent after a same-day hash, and relays the
  events with `SendTelemetry`. See DEPLOY.md section 7 and
  [`docs/telemetry-client.md`](docs/telemetry-client.md).
- **`hub-key`**: create / list / revoke agent API keys; `--telemetry-app`,
  `allow-telemetry` and `create-reader` for app telemetry.
- **Read service** (`sentiread`): a separate binary that reads the same
  Postgres with its own per-app key scoping — a `read:telemetry` key sees
  exactly the apps on its key row (empty = none). Intended to run against a
  read-only DB role; the hub's own read API and dashboard stay until the
  standalone frontend replaces them.

Identity is the API key: the hub reads `agent_id`/`hostname` from the key row.
The wire protocol (`proto/sentinel.proto`) carries no identity fields.

## Quick start

```bash
cp config.example.yaml config.yaml
export DATABASE_URL=postgresql://user@localhost/sentinel

# hub (applies migrations on startup)
cargo run -- --hub

# create an agent key (printed once)
cargo run -- hub-key create web-01 --hostname web-01
cargo run -- hub-key list
cargo run -- hub-key revoke <key_id>

# daemon (on each monitored server)
SENTINEL_API_KEY_FILE=/etc/sentinel/key cargo run -- --daemon
```

Exactly one of `--hub` / `--daemon` is required (or the `hub-key` subcommand).
`-c <path>` selects the config file (default `config.yaml`; a missing file
means defaults).

For a production install (Postgres, systemd units, certbot, keys, Docker log
access, troubleshooting) see [DEPLOY.md](DEPLOY.md). The step-by-step order for a
hub and a daemon that relays app telemetry is [RUNBOOK.md](RUNBOOK.md).

## TLS

The hub serves TLS when `hub.tls.enabled` is true, reading PEM `cert` (full
chain) and `key` files. A bad or missing cert aborts startup; it never falls
back to plaintext. Binding a non-loopback address without TLS is refused
(Tailscale addresses are allowed with a warning).

```yaml
hub:
  grpc_host: 0.0.0.0
  tls:
    enabled: true
    cert: /etc/letsencrypt/live/hub.example.com/fullchain.pem
    key: /etc/letsencrypt/live/hub.example.com/privkey.pem
```

Daemons use TLS when `hub_addr` starts with `https://` (or
`daemon.tls.enabled: true`) and trust the OS certificate store, so a public
CA such as Let's Encrypt needs no extra setup. For a private CA set
`daemon.tls.ca_cert`; to connect by IP set `daemon.tls.server_name`. A daemon
refuses to send its API key over plaintext to anything except loopback or a
Tailscale address.

Certificates are read at startup: restart the hub after renewal (for example
with a certbot `--deploy-hook "systemctl restart sentinel-hub"`). Client
certificates (mTLS) are not supported; the API key is the identity.

## Layout

Cargo workspace; `migrations/` at the root is shared by both services.

```
crates/sentinel/        the hub + daemon binary
  proto/sentinel.proto  gRPC contract
  src/log_scanner/      tailer, parsers, filter, classifier, pipeline
  src/telemetry/        beacon envelope, UA families, day-salted visitor hash
  src/hub/              grpc, validate, retention, keys_cli, http + dashboard
  src/daemon/           forwarding client, host logs, metrics, Docker logs, beacon route
  src/db/               pool + repositories
  src/wire.rs           protocol limits both roles share
  src/net.rs            loopback / Tailscale address checks
crates/sentinel-auth/   API-key auth shared by the hub and the read service
crates/sentiread/       standalone telemetry read service (per-app key scoping)
migrations/             consolidated schema + telemetry_events (shared)
deploy/                 systemd units and env examples (see DEPLOY.md)
```

## Differences from v1

Removed: TUI, REST API + React dashboard, local-DB daemon (the old daemon and
agent are merged), service_tracker, PID files, app-event ingestion and the
dashboard/app key roles. Keys are now agent-only.

## Development

```bash
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
```

Four tailer tests are ignored on macOS (FSEvents timing). The Postgres tests in
`crates/sentinel/tests/telemetry_pg.rs`, `tests/retention_pg.rs`, `tests/keys_pg.rs`
and `crates/sentiread/tests/read_pg.rs` run only with
`SENTINEL_TEST_DATABASE_URL` set to a disposable database (they apply the
migrations to it):

```bash
SENTINEL_TEST_DATABASE_URL=postgresql://localhost/sentinel_test cargo test
```

CI (`.github/workflows/ci.yml`) runs the same fmt, clippy and test commands on
every pull request and on pushes to `master`, then `cargo audit` against the
RustSec database (the Postgres tests skip there).
