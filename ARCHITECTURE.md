# Sentinel v2 — Architecture & Deployment Walkthrough

A deep dive into what the v2 binary does and what actually happens when it is
run on two servers (one hub, one monitored host). For a quick start, TLS setup,
and production install steps see [README.md](README.md) and
[DEPLOY.md](DEPLOY.md).

## What it is

Sentinel v2 is a single Rust binary (v0.2.0) that runs in one of two roles:

```
 daemon (one per monitored server)                     hub (one, central)
 tail → parse → filter → classify  ──gRPC──▶  auth (API key) → validate → Postgres
 + host metrics + Docker logs                       retention prune (daily)
```

- **Hub** (`sentinel --hub`) — a *passive* gRPC ingestion server. It
  authenticates with API keys, validates the payload, stores it in Postgres, and
  prunes old data on a schedule. It does **no** parsing or classification and
  has no HTTP side.
- **Daemon** (`sentinel --daemon`) — a *stateless forwarder* with no local
  database. It tails local log files, runs the parse→filter→classify pipeline
  **locally**, collects host metrics, tails Docker logs, and ships everything to
  the hub over gRPC.

The single most important architectural rule (see `README.md`,
`proto/sentinel.proto`, and `AGENTS.md`): **the API key is the
identity.** The wire protocol carries *no* identity fields — the hub reads
`agent_id`/`hostname` from the key's database row. This is why you create one
key per host.

## The three things a daemon reports

From `crates/sentinel/src/daemon/mod.rs` (`run`), the main loop always runs
metrics, and optionally runs the two log paths:

| Data | Gate | Interval (default) | Source |
|------|------|--------------------|--------|
| **System metrics** | always | `metrics_interval_secs: 30` | `src/daemon/metrics.rs` (CPU/mem/disk/load/net via `sysinfo`) |
| **Host logs** (nginx access + `auth.log`) | `daemon.logs_enabled: true` | `log_flush_interval_secs: 5`, batches of `log_batch_size: 100` | `src/daemon/logs.rs` + `src/log_scanner/` |
| **Docker container logs** | `daemon.containers: [names]` | same flush interval | `src/daemon/docker_logs.rs` |

(Paths in the table are relative to `crates/sentinel/`.)

## The host-log pipeline

`crates/sentinel/src/log_scanner/` does the real work, entirely on the daemon:

1. **Tail** — `tailer/mod.rs` uses `notify` (inotify) to watch
   `/var/log/nginx/*-access.log` and `/var/log/auth.log`, reads existing content
   at startup, follows appends, adopts new files, and survives logrotate.
2. **Parse** — `pipeline.rs` picks a parser by filename
   (`ParserRegistry::default_registry`): `auth.log` → syslog parser, everything
   else → nginx access-log parser.
3. **Filter** — `filter.rs` decides noise: excluded IPs, health-check paths,
   static assets, known bots → stored as `is_noise = true` with the raw line
   suppressed; scanner/recon paths (e.g. `/wp-admin`, `/.env`) → flagged as
   security.
4. **Classify** — `classifier/mod.rs` runs substring pattern rules
   (`patterns.rs`) plus heuristics to tag threats: SQLi, XSS, path traversal,
   command injection, brute-force, scanners, sensitive-file access → a
   `threat_level` (none→critical) and categories.
5. **Batch + forward** — `scanner.rs` batches entries; the `GrpcSink` in
   `daemon/logs.rs` converts each to a `ParsedLogEntry` proto and calls
   `SendLogs`. On failure the batch is re-queued and retried.

## The hub side

- **`grpc.rs`** implements `Ingest::send_metrics` and `Ingest::send_logs`. Each
  handler: authenticates → checks permission (`ingest:metrics` /
  `ingest:logs`) → requires an agent-bound key → validates (never
  re-parses/re-classifies) → `get_or_create`s `services` rows → batch-inserts.
- **`auth.rs`** is a defense-in-depth verification chain: per-IP rate limit
  (20/min, `governor`) → format check → 60s verified-key cache → indexed DB
  lookup by `key_id` → one argon2 verify on cache miss. Raw keys are
  argon2-hashed; only the hash + public `key_id` prefix are stored.
- **`retention.rs`** prunes `log_entries` (`retention_days: 90`) and
  `system_metrics` (`metrics_retention_days: 30`) once at startup, then daily.
- **`run_hub.rs`** runs migrations on startup, then serves gRPC + retention
  until SIGTERM.

The schema is 5 tables (`migrations/20261001000000_initial_schema.sql`):
`services`, `log_entries`, `system_metrics`, `agents`, `api_keys`.

## Deploying on two servers

This is exactly the deployment the project is designed for (see the roles table
at the top of `DEPLOY.md`).

### Server A — the Hub

**Requirements:** Postgres (localhost is fine), an open gRPC port, and a TLS
certificate if it binds a public address.

1. `cargo build --release`, install the binary, create the `sentinel` system
   user + `/etc/sentinel`.
2. Create Postgres role + database, making `sentinel` the **owner** (the hub
   runs its own migration at startup and needs to create tables and the
   `uuid-ossp` extension) — `DEPLOY.md` §2.1.
3. Write `/etc/sentinel/hub.env` (the `DATABASE_URL`) and
   `/etc/sentinel/hub.yaml`:

   ```yaml
   hub:
     enabled: true
     grpc_host: 0.0.0.0     # public bind REQUIRES tls.enabled
     grpc_port: 50051
     retention_days: 90
     metrics_retention_days: 30
     tls: { enabled: true, cert: ..., key: ... }
   ```

4. Install `deploy/systemd/sentinel-hub.service`, then
   `systemctl enable --now sentinel-hub`.

**At first start** (`run_hub.rs::run`): it validates the bind (a public bind
without TLS is *refused* — it will not start), validates the TLS cert files
exist, **applies the migration creating the 5 tables**, binds the gRPC
listener, runs the first retention pass, and logs
`hub listening grpc=0.0.0.0:50051 tls=true`. Then it just waits. **Nothing
happens yet** — the hub is passive; with no daemon connected, no data arrives.

5. Create the daemon's key:

   ```bash
   sentinel hub-key create web-01 --hostname web-01.example.com
   ```

   This prints a `snt_...` key **once**. Only the argon2 hash + `key_id` are
   stored.

### Server B — the Daemon (the monitored server)

**Requirements:** read access to the local logs (the unit adds the `adm` group),
a network path to the hub, and the API key file. No database.

1. Install the *same* binary. Create the `sentinel` user + `/etc/sentinel`.
2. Write the key once to `/etc/sentinel/daemon.key` (the unit sets
   `SENTINEL_API_KEY_FILE` to it, so the key never sits in the config).
3. Configure nginx to emit the expected format and one access log per vhost
   named `<vhost>-access.log` (`DEPLOY.md` §3.1) — this is what gives each vhost
   its own service + response times.
4. Write `/etc/sentinel/daemon.yaml`:

   ```yaml
   log_watching:
     directories: [{ path: /var/log/nginx, pattern: "*-access.log" }]
     files: [/var/log/auth.log]
   daemon:
     enabled: true
     hub_addr: https://hub.example.com:50051   # https ⇒ TLS on
     logs_enabled: true
     metrics_interval_secs: 30
     log_flush_interval_secs: 5
     containers: []
   ```

5. Install `deploy/systemd/sentinel-daemon.service`, then
   `systemctl enable --now sentinel-daemon`.

**At start** (`daemon/mod.rs::run`): it resolves the API key, then connects to
the hub with exponential backoff (1s → 60s ceiling) until it reaches the hub. It
refuses to send the key over plaintext to anything but loopback or a Tailscale
address, so an `https://` address (or Tailscale) is mandatory here.

### The steady state

- **Every ~30s**: the daemon sends one `MetricPoint`. The hub upserts an
  `agents` row (first/last-seen) and inserts a `system_metrics` row tagged with
  the host from the key row. So an `agents` row appears as soon as the first
  metric lands (`DEPLOY.md` §4).
- **As log lines are written**: the daemon tails → parses → filters →
  classifies → batches → `SendLogs` (parsed entries). The hub validates each
  field, resolves/creates `services` rows per vhost, and inserts `log_entries`
  with `source_host` from the key, `is_noise`, `threat_level`,
  `threat_categories`, etc.
- **If Docker is configured**: raw container lines go through the bounded
  batcher into `SendLogs` (raw `LogLine`s); the hub stores them with level
  `error` (stderr) / `info` (stdout).

### Verify (on the hub)

You verify with `psql` (`DEPLOY.md` §4) or through the dashboard's API:

```sql
SELECT (SELECT count(*) FROM log_entries)    AS logs,
       (SELECT count(*) FROM system_metrics) AS metrics,
       (SELECT string_agg(hostname, ', ') FROM agents) AS hosts;

SELECT source_host, level, threat_level, left(message, 60)
FROM log_entries ORDER BY timestamp DESC LIMIT 10;
```

## Caveats that will actually bite you

- **Per-IP request budget.** The hub caps each source IP at 20 requests/minute
  (burst 20), and *every* request counts. The defaults (~2 metrics/min + up to
  12 log flushes/min ≈ 14/min) fit. If you drop `metrics_interval_secs` /
  `log_flush_interval_secs` to 1–2s you will hit `ResourceExhausted` and starve
  your own batches (`DEPLOY.md` §3.2 "Request budget"). Also: all daemons behind
  one NAT/proxy IP share a single budget.
- **TLS is load-bearing.** The hub refuses to bind a public address without
  TLS, and the daemon refuses to send its key in plaintext to a
  non-loopback/non-Tailscale host. With two separate servers over the internet
  you *must* have a valid TLS cert on the hub (Let's Encrypt works with zero
  client-side setup). A certbot renewal hook must `systemctl restart
  sentinel-hub`, because certs are read only at startup.
- **Clock sync.** The hub rejects timestamps more than 30 days old or more than
  5 minutes in the future. Keep NTP on both boxes; old backlog on a first start
  is skipped.
- **Dashboard request budget.** `sentiread` allows 20 requests per minute per
  source address (every request counts, cache hits included). The dashboard is
  built for it: coarse endpoints, a 60 s stale time and a 15 s live-tail poll;
  a 429 shows a "wait a minute" message.
- **One key per host.** Identity = key. To add a third server, create another
  key and run another daemon; to cut a host off, `hub-key revoke <key_id>`
  (takes effect within 60s due to the verified-key cache, or immediately on hub
  restart).
- **All state is in Postgres.** Daemons keep nothing locally, so a backup is
  just `pg_dump sentinel`, and a restored DB keeps every key valid.
  `log_entries` is the big table — the thing to watch for disk growth
  (mitigated by `is_noise` entries storing no raw line, and by retention).
- **Docker (optional).** If you tail containers, grant read-only ACLs on
  `/var/lib/docker/containers` — do *not* add the service user to the `docker`
  group (that is root-equivalent). If you do not use Docker, leave
  `containers: []` and drop that path from `ReadOnlyPaths`.

## Scope note

v2 is deliberately stripped down (see the "Differences from v1" section in
`README.md`: removed TUI, local-DB daemon, the separate agent, service
tracking, PID files). There is no alerting. The two servers give you a central
Postgres that accumulates threat-classified logs, host metrics and app
telemetry from the monitored hosts; the dashboard reads it through
`sentiread`, and you can always query it directly with `psql`.

The read path is **`sentiread`**, a separate binary in the workspace that
reads the same Postgres (intended: a read-only role) and serves the
dashboard's API. It never writes and never ingests. The key row decides what
a caller sees: a `read:telemetry` key reads exactly the apps on its
`api_keys.telemetry_apps` row (empty = none; `/insights` for any other app is
403), and a `read:ops` key reads the operational data — hosts and metrics,
nginx and Docker logs, the security summary and the log browser. The hub has
no HTTP side and keeps no ingest counters of its own; the dashboard's daemons
panel derives liveness from `agents.last_seen_at` and recent telemetry events,
and the daemon counts its own beacons and drops in its journal.

**The dashboard** is `web/`: React + Vite + Mantine + TanStack Query/Router,
built to static files. nginx serves it at the public name and proxies `/api/`
to `sentiread` on loopback. It is unlocked with a reader key, which is kept in
`sessionStorage` (optionally `localStorage`) and sent as `X-API-KEY`; API
values are rendered as text only. App telemetry is anonymous beacons from a
web app, relayed by the daemon's loopback beacon route and stored in
`telemetry_events` (apart from `log_entries`; nothing joins them). DEPLOY.md
section 7 has the setup; `docs/telemetry-client.md` the page side.

## Supporting source files

- Roles & architecture: `README.md`, `DEPLOY.md` (roles table)
- Binary modes: `crates/sentinel/src/main.rs`, `crates/sentinel/src/lib.rs`
- gRPC contract (no identity fields): `crates/sentinel/proto/sentinel.proto`
- Schema (shared by both services): `migrations/20261001000000_initial_schema.sql`
- Hub startup / migration / retention: `crates/sentinel/src/hub/run_hub.rs`, `src/hub/retention.rs`
- Ingestion + validation: `crates/sentinel/src/hub/grpc.rs`, `src/hub/validate.rs`
- API-key auth (shared by hub and read service): `crates/sentinel-auth/src/lib.rs`
- Key management: `crates/sentinel/src/hub/keys_cli.rs`
- Read service: `crates/sentiread/src/http.rs` (routes, auth, telemetry),
  `src/ops.rs` (hosts, metrics, nginx, docker, security, logs),
  `src/query.rs` (window, cursor and parameter validation),
  `src/store.rs` (read-only KeyStore), `src/config.rs` (bind guard),
  `tests/read_http.rs` + `tests/read_pg.rs` (scoping, ops API)
- Read models and SQL: `crates/sentinel/src/db/repositories/`
  (`log_entry_repo.rs`, `system_metric_repo.rs`, `agent_repo.rs`,
  `telemetry_repo.rs`)
- Dashboard: `web/` (`src/api/`, `src/hooks/`, `src/pages/`,
  `src/components/`, `src/router.tsx`)
- Daemon loop, connect/backoff, transport guard: `crates/sentinel/src/daemon/mod.rs`
- Host-log forwarding sink: `crates/sentinel/src/daemon/logs.rs`
- Metrics collection: `crates/sentinel/src/daemon/metrics.rs`
- Docker log tailing: `crates/sentinel/src/daemon/docker_logs.rs`
- Bounded log buffer: `crates/sentinel/src/daemon/batcher.rs`
- Pipeline parse→filter→classify: `crates/sentinel/src/log_scanner/pipeline.rs`,
  `filter.rs`, `classifier/mod.rs`
- Tailing & rotation: `crates/sentinel/src/log_scanner/tailer/mod.rs`
- Defaults (intervals, buffers, batch sizes): `crates/sentinel/src/config.rs`
- App telemetry: `crates/sentinel/src/telemetry/` (envelope, UA, visitor hash),
  `src/daemon/beacon.rs` (beacon route + forwarding), `src/hub/grpc.rs`
  (`send_telemetry`), `src/db/repositories/telemetry_repo.rs` (storage,
  insights), `migrations/20261209000000_telemetry.sql`
- Hardened units (adm group, key file, Docker ACL path):
  `deploy/systemd/sentinel-daemon.service`, `sentinel-hub.service`,
  `sentiread.service`
