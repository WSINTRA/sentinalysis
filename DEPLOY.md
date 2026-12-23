# Deploying Sentinel v2

Two kinds of machine:

| Role | Runs | Needs |
|------|------|-------|
| **Hub** (one) | `sentinel --hub` | Postgres, an open gRPC port, a TLS certificate |
| **Monitored host** (many) | `sentinel --daemon` | Read access to local logs, network path to the hub, an API key |

A daemon can also relay anonymous telemetry from a web app on its server
(section 7).

The hub is passive. Until a daemon is running and holding a valid key, nothing
is reported. Daemons need no database.

Paths below assume Debian/Ubuntu and `/usr/local/bin/sentinel`. Unit files are
in [`deploy/systemd/`](deploy/systemd).

## 1. Build

Build on Linux for the servers' architecture (a macOS build will not run on
them). It needs Rust 1.85 or newer (edition 2024), `build-essential` and
`pkg-config`, and protoc 3.15 or newer (`protobuf-compiler`; check
`protoc --version`, or set `PROTOC` to a release binary). For the two-server
setup with app telemetry, [RUNBOOK.md](RUNBOOK.md) is the whole order.

```bash
cargo build --release
sudo install -m 0755 target/release/sentinel /usr/local/bin/sentinel
```

The binary is self-contained: the database migration is compiled in and the
hub applies it on startup. Build once and copy the same binary to every host
(match the target architecture).

On every host (hub and monitored), create the service user and config dir:

```bash
sudo useradd --system --home /etc/sentinel --shell /usr/sbin/nologin sentinel
sudo install -d -m 0750 -o root -g sentinel /etc/sentinel
```

## 2. Hub

### 2.1 Postgres

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE sentinel LOGIN PASSWORD 'CHANGE-ME';
CREATE DATABASE sentinel OWNER sentinel;
SQL
```

Make `sentinel` the database **owner**: the hub runs its own migration at
startup and needs to create tables. The migration runs
`CREATE EXTENSION "uuid-ossp"`; on Postgres 13+ the database owner may do
that. On older versions, run it once as a superuser:
`sudo -u postgres psql -d sentinel -c 'CREATE EXTENSION "uuid-ossp"'`.

Keep Postgres on localhost (or a private network). Only the hub connects to it.

### 2.2 Environment and config

```bash
sudo install -m 0600 -o sentinel -g sentinel deploy/hub.env.example /etc/sentinel/hub.env
sudoedit /etc/sentinel/hub.env      # set the real DATABASE_URL password
```

`/etc/sentinel/hub.yaml` (see [`config.example.yaml`](config.example.yaml)):

```yaml
hub:
  enabled: true
  grpc_host: 0.0.0.0          # see "Network exposure" below
  grpc_port: 50051
  retention_days: 90          # log_entries; 0 disables pruning
  metrics_retention_days: 30  # system_metrics; 0 disables pruning
  tls:
    enabled: true
    cert: /etc/sentinel/tls/fullchain.pem
    key: /etc/sentinel/tls/privkey.pem
```

Retention matters: log entries contain client IPs, paths, and raw lines.
Pruning runs once at startup and then every 24 hours.

### 2.3 Network exposure

The hub refuses to start in these cases, so a misconfiguration cannot expose
plaintext:

- A non-loopback `grpc_host` without `tls.enabled` is refused. Tailscale
  addresses (`100.64.0.0/10`) are the exception: they are allowed without TLS
  with a warning, because WireGuard already encrypts the link.
- `tls.enabled` with a missing, unreadable, or non-PEM cert or key aborts
  startup. It never falls back to plaintext.

Pick one:

- **Public internet + TLS** (section 2.4): bind `0.0.0.0`, open the port in the
  firewall (`sudo ufw allow 50051/tcp`).
- **Tailscale only**: set `grpc_host` to the hub's tailnet address, leave TLS
  off or on, and do not open the port publicly.

### 2.4 TLS certificate

Use a certificate from a public CA so daemons trust it through the OS store
with no extra setup. With certbot (DNS name `hub.example.com` pointing at the
hub):

```bash
sudo certbot certonly --standalone -d hub.example.com
```

The service user cannot read `/etc/letsencrypt` (the private key is root-only),
so a deploy hook copies the files to a directory it can read, then restarts the
hub. The hub reads certificates only at startup, so a restart is required
after every renewal.

```bash
sudo install -d -m 0750 -o root -g sentinel /etc/sentinel/tls
sudo tee /etc/letsencrypt/renewal-hooks/deploy/sentinel-hub.sh >/dev/null <<'EOF'
#!/bin/sh
set -e
D=/etc/letsencrypt/live/hub.example.com
install -m 0644 -o root -g sentinel "$D/fullchain.pem" /etc/sentinel/tls/fullchain.pem
install -m 0640 -o root -g sentinel "$D/privkey.pem"   /etc/sentinel/tls/privkey.pem
systemctl restart sentinel-hub
EOF
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/sentinel-hub.sh
sudo /etc/letsencrypt/renewal-hooks/deploy/sentinel-hub.sh   # first install
```

`--standalone` needs port 80 free during issuance and renewal. Use another
certbot plugin (DNS challenge, webroot) if port 80 is taken.

A private CA or self-signed certificate also works. Give each daemon the CA
file (`daemon.tls.ca_cert`, section 3.3). A self-signed leaf certificate must
not be marked as a CA (`basicConstraints=CA:FALSE`).

### 2.5 Start the hub

```bash
sudo cp deploy/systemd/sentinel-hub.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-hub
journalctl -u sentinel-hub -f
```

Expect `hub listening grpc=0.0.0.0:50051 tls=true`. The first start also logs
the retention passes and creates the tables.

### 2.6 Create an API key per monitored host

The key is the daemon's identity. The hub takes `agent_id` and `hostname` from
the key's database row, never from the daemon. One key per host, so you can
revoke hosts individually.

```bash
sudo -u sentinel bash -c 'set -a; . /etc/sentinel/hub.env; \
  sentinel hub-key create web-01 --hostname web-01.example.com'
```

The raw key (`snt_...`) is printed **once**. Only an argon2 hash is stored, so
it cannot be recovered; lose it and you must create a new key.

```bash
sudo -u sentinel bash -c 'set -a; . /etc/sentinel/hub.env; sentinel hub-key list'
sudo -u sentinel bash -c 'set -a; . /etc/sentinel/hub.env; sentinel hub-key revoke <key_id>'
```

A revoked key can keep working for up to 60 seconds (verified-key cache). Restart
the hub to cut it off immediately.

## 3. Monitored host

### 3.1 Log sources

The default sources are nginx access logs and `/var/log/auth.log`. For nginx,
use the log format the parser expects. The trailing `$host` and `$request_time`
fields are what give each vhost its own service and response times.

`/etc/nginx/nginx.conf`:

```nginx
log_format sentinel_combined
    '$remote_addr - $remote_user [$time_local] '
    '"$request" $status $body_bytes_sent '
    '"$http_referer" "$http_user_agent" '
    '"$host" $request_time';
```

One access log per vhost, named `<vhost>-access.log`:

```nginx
server {
    server_name api.example.com;
    access_log /var/log/nginx/api.example.com-access.log sentinel_combined;
    error_log  /var/log/nginx/api.example.com-error.log;
}
```

Watch only the access logs. The default pattern `*.log` also matches error
logs, which are not in access-log format. Use `"*-access.log"` as in the
config below. Rotated files (`*.log.1`, ...) are ignored and new files are
picked up, so standard logrotate works:

```
/var/log/nginx/*-access.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    create 0640 www-data adm
    sharedscripts
    postrotate
        [ -f /var/run/nginx.pid ] && kill -USR1 $(cat /var/run/nginx.pid)
    endscript
}
```

The unit adds the `adm` group so the unprivileged user can read both nginx
and `auth.log` on Debian/Ubuntu. On other distributions, grant read access to
the group that owns those files.

### 3.2 Key and config

```bash
printf 'snt_...\n' | sudo install -m 0600 -o sentinel -g sentinel /dev/stdin /etc/sentinel/daemon.key
```

`/etc/sentinel/daemon.yaml`:

```yaml
log_watching:
  directories:
    - path: /var/log/nginx
      pattern: "*-access.log"
  files:
    - /var/log/auth.log

daemon:
  enabled: true
  hub_addr: https://hub.example.com:50051
  logs_enabled: true          # without this only metrics are sent
  metrics_interval_secs: 30   # keep the defaults; see "Request budget" below
  log_flush_interval_secs: 5
  containers: []              # Docker container names to tail; empty = none
```

The key comes from `SENTINEL_API_KEY_FILE` (set in the unit), so it is never in
the config file.

**Request budget.** The hub limits each source IP to 20 requests per minute
(burst 20), and *every* request counts, successful ones included. A daemon
makes one request per metrics sample and one per log batch, so keep the defaults
(`metrics_interval_secs: 30`, `log_flush_interval_secs: 5`, about 14
requests/minute when logs are flowing). Setting either interval to 1 to 2
seconds exhausts the budget within seconds: the hub answers
`ResourceExhausted`, metrics and log batches starve each other, and log batches
are retried instead of delivered. In a short test with both intervals at 1s, no
log rows were stored. Two further consequences: a busy host that fills batches
of `log_batch_size` lines faster than every 5 seconds can also hit the limit, and
all daemons behind one NAT or proxy address share a single budget. If either
applies, the limit needs to change in the hub (it is not configurable today).

The daemon sends its API key in every request. It therefore refuses to start
with a plaintext `hub_addr` unless the host is loopback or a Tailscale address.

If you tail Docker logs, list the container names. Do not add the service user
to the `docker` group (that is root-equivalent). Grant read-only ACLs instead,
and re-run them after major Docker upgrades:

```bash
sudo setfacl -m u:sentinel:x /var/lib/docker
sudo setfacl -R -m u:sentinel:rX /var/lib/docker/containers
sudo setfacl -R -d -m u:sentinel:rX /var/lib/docker/containers
```

Without Docker, leave `containers: []` and drop `/var/lib/docker/containers`
from `ReadOnlyPaths` in the unit.

### 3.3 Private CA or connecting by IP

```yaml
daemon:
  hub_addr: https://203.0.113.10:50051
  tls:
    ca_cert: /etc/sentinel/hub-ca.pem   # extra CA to trust (private/self-signed)
    server_name: hub.internal           # name the hub cert is valid for
```

The OS trust store is always used; `ca_cert` only adds to it.

### 3.4 Start the daemon

```bash
sudo cp deploy/systemd/sentinel-daemon.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-daemon
journalctl -u sentinel-daemon -f
```

Expect `host-log forwarding started`, then `flushed N log entries`. If the hub is
unreachable at startup the daemon retries with backoff up to 60 seconds and
keeps retrying. Once connected, a hub outage does not lose log entries: the
scanner retries each batch. Docker lines are buffered up to `log_buffer_max`
(default 10,000) and the oldest are dropped past that.

## 4. Verify

On the hub:

```bash
sudo -u postgres psql -d sentinel -c "
  SELECT (SELECT count(*) FROM log_entries)    AS logs,
         (SELECT count(*) FROM system_metrics) AS metrics,
         (SELECT string_agg(hostname, ', ') FROM agents) AS hosts;"
sudo -u postgres psql -d sentinel -c "
  SELECT source_host, level, threat_level, left(message, 60)
  FROM log_entries ORDER BY timestamp DESC LIMIT 10;"
```

Metrics arrive within one `metrics_interval_secs`. Log rows appear as the
daemon reads lines. An `agents` row appears once the first metric sample is
accepted.

## 5. Operations

**Upgrade.** Build the new binary, install it on the hub first (it migrates the
schema on start), then on the monitored hosts. Restart each service:
`sudo systemctl restart sentinel-hub` / `sentinel-daemon`.

**Backup.** All state is in Postgres: `pg_dump sentinel`. Daemons keep no state.
Key hashes are in `api_keys`, so a restored database keeps every key valid.

**Rotate a key.** Create a new key for the host, replace
`/etc/sentinel/daemon.key`, restart the daemon, then revoke the old `key_id`.

**Disk.** `log_entries` is the large table. Lower `retention_days` if it grows
too fast. Noise entries (health checks, static assets, bots) are stored with
`is_noise = true` and no raw line, so filter on that when querying.

## 6. Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| Hub exits: `refusing to bind without TLS` | Non-loopback `grpc_host` with `tls.enabled: false`. Enable TLS or bind loopback/Tailscale. |
| Hub exits: `hub.tls.cert ... does not exist` | Wrong path, or the `sentinel` user cannot read it. Check the deploy hook and `ReadOnlyPaths=/etc/sentinel`. |
| Hub exits: `DATABASE_URL environment variable not set` | `EnvironmentFile` missing or unreadable by the `sentinel` user. |
| Hub migration error `permission denied` / `uuid-ossp` | `sentinel` is not the database owner, or the extension needs a superuser (section 2.1). |
| Daemon repeats `hub connect failed: transport error` | Hub down or port blocked, or TLS verification failing (cert not trusted, wrong name). Test with `openssl s_client -connect hub.example.com:50051 -servername hub.example.com`. For a private CA set `daemon.tls.ca_cert`. |
| Daemon exits: `refusing to send the API key in plaintext` | `hub_addr` is not `https://` and not loopback/Tailscale. |
| Daemon logs `unauthenticated` / `invalid API key` | Wrong key file, key revoked, or the hub DB was recreated. |
| Daemon logs `ResourceExhausted: too many authentication attempts` | The hub's per-IP request budget (see "Request budget" in section 3.2) is used up. Raise `log_flush_interval_secs` / `metrics_interval_secs`, and check how many daemons share one source IP. |
| `permission denied` reading logs | Service user lacks the log group (`SupplementaryGroups=adm`) or the file mode is stricter than `0640`. |
| Metrics arrive but no log rows | `daemon.logs_enabled` is false, `log_watching` paths or pattern do not match, or lines are not in the expected format. |
| Some old lines never appear | The hub rejects timestamps more than 30 days old or 5 minutes in the future. Keep clocks in sync with NTP; old backlog on first start is skipped. |
| Docker lines missing | `containers` empty or names do not match, or the ACLs in section 3.2 are not applied. |

Logs from both services go to the journal (`journalctl -u sentinel-hub`). Set
`RUST_LOG=sentinel=debug` in the unit environment for more detail, including
per-batch rejection reasons on the hub.

The hardening options in the unit files (`ProtectSystem=strict`,
`SystemCallFilter`, empty capability set, and so on) are conservative presets.
If a service fails to start after an OS change, `journalctl -u <unit>` shows
which restriction blocked it; relax that one line rather than removing them all.

## 7. App telemetry (web app beacons)

Besides logs and metrics, a daemon can relay anonymous product telemetry from
a web app on its server. The first app is a browser game. The page posts
small JSON beacons to its own site; nginx hands them to the
daemon on loopback; the daemon checks them, turns the visitor's address
into a same-day hash, drops the address and user agent, and forwards the
events to the hub. The hub stores them in `telemetry_events`; `sentiread`
serves the read API and the web dashboard (built from `web/`) reads it through
`sentiread`. The page side is in
[`docs/telemetry-client.md`](docs/telemetry-client.md).

```text
browser ──POST https://game.example.com/api/beacon──▶ nginx (198.51.100.13)
        ──▶ daemon 127.0.0.1:9100  (origin, size, rate, bot flag, visitor hash; IP + UA dropped)
        ──gRPC/TLS SendTelemetry──▶ hub sentinel.example.com:50051 (203.0.113.10)
        ──▶ Postgres telemetry_events ──▶ sentiread ──▶ https://sentinel.example.com
```

The layout this section sets up:

| Machine | Runs |
|---|---|
| Hub server, 203.0.113.10 | Postgres, `sentinel --hub` (gRPC with TLS on :50051), `sentiread` (HTTP on 127.0.0.1:8081), nginx serving `sentinel.example.com` (the dashboard and `/api/`) |
| App server, 198.51.100.13 | nginx for `shop.example.com` and `game.example.com`, one `sentinel --daemon` doing both jobs |

Addresses and names in this section are placeholders; the real ones are kept
outside the repository (see `deploy/private-notes.md.example`).

### 7.1 Privacy rules this setup keeps

- **The daemon never reads the game's nginx logs.** `log_watching.exclude_files`
  skips `game.example.com-*` files whatever the directory pattern says, and
  `exclude_vhosts` drops any line whose `$host` is `game.example.com` in a
  shared log. (The game's site is meant to keep its access log off; the
  exclusion keeps it that way if someone turns it on.) The example config has
  both.
- **The two data sets never mix.** `shop.example.com`'s access-log lines
  (with client IPs) go to `log_entries` through the log pipeline. Beacons go to
  `telemetry_events` through the beacon route. Different code paths,
  different tables, no join. The visitor-hash salt lives only in the beacon
  route; the log pipeline never sees it, and no log IP is ever hashed.
- **No address or user agent leaves the game server.** The beacon route reads
  the address once for the rate limiter (an in-memory key) and the visitor
  hash, and reads the user agent once for the browser and OS family. Neither
  is logged, stored or forwarded. The gRPC messages have no field that could
  hold them.
- **Visitor hashes cannot be linked across days.** The salt is random, held
  only in memory and replaced at UTC midnight. A daemon restart starts a new
  salt, so a returning visitor may be counted twice that day.
- **Retention:** `hub.telemetry_retention_days` (default 90), pruned by the
  same daily job as logs.

### 7.2 Hub: DNS, TLS, HTTP

**DNS.** Add an A record `sentinel.example.com → 203.0.113.10`
(there is none yet). Everything below needs it.

**Certificate.** nginx on the hub server already owns port 80, so issue with
the nginx plugin rather than `--standalone`:

```bash
sudo certbot certonly --nginx -d sentinel.example.com
```

**gRPC over the internet with TLS.** The daemon on 198.51.100.13 reaches the
hub over the public internet, so gRPC must be TLS (the hub refuses a public
plaintext bind, and the daemon refuses to send its key in plaintext). Two
ways; pick one.

*Option A (recommended): the hub serves TLS itself.* Use the deploy hook from
section 2.4 with `D=/etc/letsencrypt/live/sentinel.example.com`, then:

```yaml
hub:
  grpc_host: 0.0.0.0
  grpc_port: 50051
  tls:
    enabled: true
    cert: /etc/sentinel/tls/fullchain.pem
    key: /etc/sentinel/tls/privkey.pem
```

Open the port to the daemon's server only:

```bash
sudo ufw allow from 198.51.100.13 to any port 50051 proto tcp
```

The hub sees each daemon's own address, so each gets its own request budget.

*Option B: nginx terminates TLS and proxies gRPC.* The hub stays on loopback
in plaintext (the bind guard allows loopback), and nginx does TLS with the
same certificate:

```nginx
server {
    listen 50051 ssl;
    http2 on;
    server_name sentinel.example.com;
    ssl_certificate     /etc/letsencrypt/live/sentinel.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sentinel.example.com/privkey.pem;
    allow 198.51.100.13;
    deny all;
    location / {
        grpc_pass grpc://127.0.0.1:50052;
        grpc_read_timeout 60s;
    }
}
```

```yaml
hub:
  grpc_host: 127.0.0.1
  grpc_port: 50052
  tls:
    enabled: false
```

With option B the hub sees every daemon as 127.0.0.1, so **all daemons share
one 20 requests/minute budget**. That is fine for the one daemon here, but not
for several. Certificate renewals need only an nginx reload, with no hub
restart.

**The read service and the dashboard.** The hub has no HTTP side; remove any
`hub.http:` block left in `/etc/sentinel/hub.yaml` (it is ignored). The
dashboard is a static build served by nginx, and every API call is proxied to
`sentiread` on loopback (install it as in section 8). Build the dashboard and
put the files where nginx can read them:

```bash
cd web
npm ci && npm run build
sudo install -d -m 0755 -o root -g root /opt/sentinel/web
sudo cp -r dist/. /opt/sentinel/web/
```

`sentiread` binds `127.0.0.1:8081` by default and refuses a non-loopback bind;
see section 8. The nginx server for `sentinel.example.com`:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name sentinel.example.com;
    ssl_certificate     /etc/letsencrypt/live/sentinel.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sentinel.example.com/privkey.pem;
    access_log off;                      # dashboard users are not monitored traffic

    root /opt/sentinel/web;
    add_header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" always;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy no-referrer always;

    location /api/ {
        proxy_pass http://127.0.0.1:8081;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;   # per-caller auth budget
    }
    # Hashed assets are immutable; index.html must be revalidated. `expires`
    # is used instead of add_header so the server-level headers stay in force.
    location /assets/ { expires 1y; }
    location = /index.html { expires -1; }
    # Client-side routes (/hosts/web-01, ...) all serve the app shell.
    location / { try_files $uri /index.html; }
}
server {
    listen 80;
    server_name sentinel.example.com;
    return 301 https://$host$request_uri;
}
```

`style-src 'unsafe-inline'` is needed because Mantine injects styles at
runtime; scripts are still `'self'` only (no inline script, no third-party
fonts). API responses carry the same security headers from `sentiread`
itself. Reload nginx (`sudo nginx -t && sudo systemctl reload nginx`) and look
for `sentiread HTTP listening` in `journalctl -u sentiread`.

### 7.3 Keys

The daemon key must be allowed each app it relays. The app name in a beacon
is data, not identity: the hub stores events only for apps on the key row,
and drops and counts the rest (`app_not_allowed` on the status panel).

New daemon key for 198.51.100.13:

```bash
sudo -u sentinel bash -c 'set -a; . /etc/sentinel/hub.env; \
  sentinel hub-key create web-01 --hostname 198.51.100.13 --telemetry-app demo-game'
```

If the server already has a key, grant it instead (existing keys lack
`ingest:telemetry`, and their allowlist is empty):

```bash
sudo -u sentinel bash -c 'set -a; . /etc/sentinel/hub.env; \
  sentinel hub-key allow-telemetry <key_id> demo-game'
```

`allow-telemetry` replaces the list, so name every app (for example
`demo-game shop` later). It takes effect within 60 seconds.

A reader key for the dashboard and API. `--ops` grants `read:ops` (hosts,
metrics, nginx and Docker logs, security); `--telemetry-app` lists the apps it
may read, and the key sees no other apps:

```bash
sudo -u sentinel bash -c 'set -a; . /etc/sentinel/hub.env; \
  sentinel hub-key create-reader dashboard --telemetry-app demo-game --ops'
```

### 7.4 The game server (198.51.100.13)

**nginx.** One nginx serves both sites. `shop.example.com` keeps its access
logs in `sentinel_combined` format for the daemon; `game.example.com` gets
the beacon location and no access log:

```nginx
server {
    server_name shop.example.com www.shop.example.com;
    access_log /var/log/nginx/shop.example.com-access.log sentinel_combined;
    error_log  /var/log/nginx/shop.example.com-error.log;
    # ... the site as today
}

server {
    server_name game.example.com www.game.example.com;
    access_log off;                       # the game is measured by its beacons only
    # ... the game as today

    location = /api/beacon {
        limit_except POST { deny all; }
        client_max_body_size 8k;
        proxy_pass http://127.0.0.1:9100/v1/telemetry/demo-game;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header X-Real-IP $remote_addr;   # overwrites anything the client sent
        proxy_set_header Host $host;
    }
}
```

The `Origin` and `User-Agent` headers pass through unchanged. If a CDN sits
in front, restore the visitor address with the `real_ip` module first;
otherwise every visitor looks like the CDN.

Do **not** open port 9100 in the firewall. The daemon refuses to bind the
beacon route to anything but loopback or Tailscale.

**Daemon config** (`/etc/sentinel/daemon.yaml`) for both jobs:

```yaml
log_watching:
  directories:
    - path: /var/log/nginx
      pattern: "*-access.log"
  files:
    - /var/log/auth.log
  exclude_files: ["game.example.com-*", "www.game.example.com-*"]
  exclude_vhosts: [game.example.com, www.game.example.com]

daemon:
  enabled: true
  hub_addr: https://sentinel.example.com:50051
  logs_enabled: true             # shop.example.com: host metrics, nginx + auth logs, threats
  metrics_interval_secs: 30
  log_flush_interval_secs: 5
  containers: []                 # list the app server's Docker containers if wanted
  telemetry:                     # game.example.com: the beacon route
    enabled: true
    listen: 127.0.0.1:9100
    apps:
      - name: demo-game
        origins: ["https://game.example.com", "https://www.game.example.com"]
    flush_interval_secs: 30
```

Restart the daemon and look for `telemetry beacon route listening`.

**Request budget.** Telemetry adds at most one `SendTelemetry` per
`flush_interval_secs` (30 s), and only when events are waiting. That is two
calls a minute on top of the roughly 14 from metrics and logs, under the
hub's 20 per minute per address. Do not set the flush interval below 15
seconds. While the hub is away, events wait in memory (up to `buffer_max`,
default 10,000; the oldest drop beyond that and are counted). A failed batch
is retried at the next tick. A batch the hub refuses as invalid or not
allowed is dropped, not retried.

**Same host.** If the hub and the app ever share a server, point
`hub_addr` at `127.0.0.1:50051` (no TLS needed on loopback) and keep
everything else the same.

### 7.5 Verify

From anywhere, a beacon through the real path (expect `204`):

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://game.example.com/api/beacon \
  -H 'Origin: https://game.example.com' -H 'Content-Type: text/plain' \
  -A 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0' \
  --data '{"v":1,"sid":"deploycheck01","seq":0,"ver":"check","t":10,"evs":[{"k":"start","t":5}]}'
```

The wrong origin gets `403`, a bad body `400`, too many beacons `429`.
Within 30 seconds the event is on the hub:

```bash
curl -s -u "me:snt_<reader key>" \
  'https://sentinel.example.com/api/v1/telemetry/insights?app=demo-game&days=1' | head -c 300
```

Then open `https://sentinel.example.com` and unlock with the reader key (it is
stored in the tab's session storage, or on the device if "remember" is
ticked, and sent as `X-API-KEY`). The Hosts page shows each daemon's online
state and latest metrics; the Telemetry section shows the app insights.

Read API (all need an API key as `X-API-KEY`, `Bearer`, or the Basic
password; `read:telemetry` for the telemetry routes, `read:ops` for the
operational ones):

| Route | Permission | Gives |
|---|---|---|
| `GET /api/v1/health` | none | `{"status":"ok"}` |
| `GET /api/v1/status` | any key | clock, version and the key's read permissions |
| `GET /api/v1/telemetry/apps` | `read:telemetry` | the apps on the key row |
| `GET /api/v1/telemetry/insights?app=demo-game&days=7` | `read:telemetry` | the whole insights document; or `from=2026-12-01&to=2026-12-07` (UTC dates, inclusive), up to 366 days |
| `GET /api/v1/telemetry/events?app=demo-game&days=7[&name=read][&limit=200]` | `read:telemetry` | the most recent raw events, newest first, with every stored label and measure (bots included, flagged); `limit` 1..=500 |
| `GET /api/v1/hosts` | `read:ops` | daemons: online, last seen, latest metrics, telemetry active |
| `GET /api/v1/hosts/{host}/metrics?range=24h` | `read:ops` | downsampled CPU, memory, disk, load and network series (`1h`, `6h`, `24h`, `7d`) |
| `GET /api/v1/nginx/services?days=1` | `read:ops` | per vhost: requests, 5xx, noise, client IPs, p95, threats |
| `GET /api/v1/nginx/{host}/{service}/summary?days=1` | `read:ops` | status classes, percentiles, traffic buckets, top paths and clients, noise reasons |
| `GET /api/v1/docker/containers?days=1` | `read:ops` | per container: lines, errors, last line |
| `GET /api/v1/security/summary?days=1&host=&service=` | `read:ops` | security events by level and category, top source addresses, latest |
| `GET /api/v1/logs?kind=nginx&host=&service=&level=&threat=&status=&noise=&security=&q=&days=&before=&limit=` | `read:ops` | entries newest first plus a `next_before` cursor; a text search spans at most 7 days |

Insights exclude bot-flagged events, except the `bot_sessions` count.
`visitor_days` sums each day's unique visitors: hashes from different days
cannot be matched, so there is no unique-visitor count over a whole window.
The hub keeps no ingest counters; the daemon counts its own beacons and drops
in its journal, and the dashboard's daemons panel reads `agents` and recent
telemetry events instead.

### 7.6 Troubleshooting telemetry

| Symptom | Likely cause |
|---------|--------------|
| Daemon exits: `daemon.telemetry.listen ... must be loopback` | The beacon route must not face the internet. Bind 127.0.0.1 and proxy with nginx. |
| Daemon exits: `cannot bind daemon.telemetry.listen` | Port 9100 is taken; pick another and change `proxy_pass`. |
| Beacons get `403` | `Origin` not exactly one of the app's `origins` (scheme, host, no trailing slash, `www.` listed separately). |
| Beacons `204` but nothing on the hub | The key lacks the app: `app_not_allowed` on the status panel, and a hub warning. Run `hub-key allow-telemetry`. |
| Daemon logs `hub refused telemetry batch; dropped` | The key lacks `ingest:telemetry`. |
| Every visitor counts as the same person, or everyone gets `429` | nginx is not setting `X-Real-IP`, or a CDN hides the address (use `real_ip`). |
| Dashboard returns to the unlock screen | The key was rejected (revoked, wrong, or the DB was recreated). Unlock with a current reader key. |
| A dashboard section says the key lacks a permission | Create the key with `--ops` (operational sections) or `--telemetry-app` (app telemetry). |
| Dashboard says "too many requests" | The 20 requests/minute per address budget is spent; wait a minute. |

## 8. Read service (`sentiread`)

`sentiread` is the dashboard's API and the per-key read path: a separate
binary in the workspace that reads the same Postgres (with a read-only role)
and serves the telemetry insights and the operational data. It never writes
and never ingests. The key row decides what a caller sees:

- `read:telemetry` — exactly the apps on its `api_keys.telemetry_apps` row
  (empty = none); `/api/v1/telemetry/apps` returns that list and
  `/insights` for any other app is `403`.
- `read:ops` — the operational sections: hosts and metrics, nginx and Docker
  logs, security events. Keys meant for a client's app must not carry it:
  those endpoints expose client addresses and raw request lines.

The dashboard (section 7.2) needs `sentiread` running; the dashboard's
reader key carries `--ops` and one `--telemetry-app` per app it shows.

### 8.1 Read-only role

The service connects with a role that cannot write, so a bug cannot touch
data. It needs `SELECT` on every table it reads, and a statement timeout so
a heavy dashboard query cannot hold the database:

```sql
CREATE ROLE sentinel_read LOGIN PASSWORD 'CHANGE-ME';
GRANT CONNECT ON DATABASE sentinel TO sentinel_read;
GRANT USAGE ON SCHEMA public TO sentinel_read;
GRANT SELECT ON api_keys, telemetry_events, log_entries, services,
                system_metrics, agents TO sentinel_read;
ALTER ROLE sentinel_read SET statement_timeout = '15s';
```

### 8.2 Install

```bash
cargo build --release          # builds sentinel and sentiread
install -m 0755 target/release/sentiread /usr/local/bin/sentiread
cp deploy/sentiread.env.example /etc/sentinel/sentiread.env
# edit: DATABASE_URL=postgresql://sentinel_read:...@127.0.0.1/sentinel
cp deploy/systemd/sentiread.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now sentiread
```

Optional `/etc/sentinel/sentiread.yaml` overrides the bind (defaults
`127.0.0.1:8081`); a non-loopback bind is refused without nginx in front.
nginx proxies `/api/` on the public name to `127.0.0.1:8081` (section 7.2).

### 8.3 Keys

```bash
# The operator's dashboard key: operational data plus the apps it may show.
sentinel hub-key create-reader dashboard --telemetry-app demo-game --ops

# A per-app key for a client or tool: telemetry insights only, no logs.
sentinel hub-key create-reader client-acme --telemetry-app acme-game
```

The key is scoped at creation; there is no in-place "allow read" command —
re-issue the key to change its apps or permissions (the running service
picks the change up within the 60s key-cache TTL). A key with no
`--telemetry-app` sees no apps at all. Every key is limited to 20 requests
per minute per source address (cache hits included); the dashboard stays
under it, and a burst from a script will see `429`.
