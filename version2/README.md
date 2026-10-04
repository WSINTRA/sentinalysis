# Sentinel v2

A stripped-back rebuild of Sentinel: a deployable **hub** and a **daemon** that
reports to it. Nothing is reported unless a daemon is running.

```
 daemon (per server)                          hub (central)
 tail -> parse -> filter -> classify   gRPC   auth (API key) -> validate -> Postgres
 + host metrics + Docker logs        ------>  retention
```

- **Hub** (`--hub`): gRPC ingestion, API-key auth, Postgres storage, daily
  retention. Passive; no REST API or dashboard.
- **Daemon** (`--daemon`): tails local logs (nginx access, auth.log), parses,
  filters noise, classifies threats, and forwards structured entries, system
  metrics and Docker container logs. No local database.
- **`hub-key`**: create / list / revoke agent API keys.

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
access, troubleshooting) see [DEPLOY.md](DEPLOY.md).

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

```
proto/sentinel.proto   gRPC contract
migrations/            single consolidated schema (5 tables)
src/log_scanner/       tailer, parsers, filter, classifier, pipeline
src/hub/               grpc, auth, validate, retention, keys_cli
src/daemon/            forwarding client, host logs, metrics, Docker logs
src/db/                pool + repositories
deploy/                systemd units and env example (see DEPLOY.md)
```

## Differences from v1

Removed: TUI, REST API + React dashboard, local-DB daemon (the old daemon and
agent are merged), service_tracker, PID files, app-event ingestion and the
dashboard/app key roles. Keys are now agent-only.

## Development

```bash
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
```

Four tailer tests are ignored on macOS (FSEvents timing).
