# Deploying Sentinel v2

Two kinds of machine:

| Role | Runs | Needs |
|------|------|-------|
| **Hub** (one) | `sentinel --hub` | Postgres, an open gRPC port, a TLS certificate |
| **Monitored host** (many) | `sentinel --daemon` | Read access to local logs, network path to the hub, an API key |

The hub is passive. Until a daemon is running and holding a valid key, nothing
is reported. Daemons need no database.

Paths below assume Debian/Ubuntu and `/usr/local/bin/sentinel`. Unit files are
in [`deploy/systemd/`](deploy/systemd).

## 1. Build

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
