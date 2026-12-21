# Runbook: the hub and a daemon that relays app telemetry

The order to build and deploy Sentinel v2 for this setup, start to finish.
Each step is short here; the details and the reasons are in
[DEPLOY.md](DEPLOY.md), which this points into.

Addresses, hostnames and site names below are placeholders. The real values
are kept outside the repository (see `deploy/private-notes.md.example`).

| Machine | Role |
|---|---|
| Hub server, 203.0.113.10 | **hub**: Postgres, `sentinel --hub`, nginx for `sentinel.example.com` |
| App server, 198.51.100.13 | **daemon**: one `sentinel --daemon`, watching `shop.example.com`'s logs and relaying `game.example.com`'s beacons |

Nothing is collected from players until the last step (stage 6) flips the
game's `STATS` switch. Stages 1 to 5 can be done and checked with the game
still sending nothing.

## Stage 0. Before you start

- [ ] DNS: an A record `sentinel.example.com → 203.0.113.10`.
  Check: `dig +short sentinel.example.com`.
- [ ] Both servers: `uname -m` gives the same architecture (probably
  `x86_64`). If they do, one binary serves both.
- [ ] A password for the `sentinel` Postgres role, kept somewhere safe.

## Stage 1. Build (on a Linux machine)

The binary has to be built for the servers' OS and architecture. A build on
a Mac is a macOS binary and will not run on the Linux servers. Build on
the hub server (or any Linux machine with the same architecture) and copy
the result to the app server.

Needs:

- **Rust 1.85 or newer** (the crate is edition 2024). `rustup` stable is fine:
  `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- **A C toolchain and pkg-config**: `sudo apt install build-essential pkg-config`
- **protoc 3.15 or newer** (the proto file uses `optional` fields).
  `sudo apt install protobuf-compiler`, then check with `protoc --version`.
  Debian 12 and Ubuntu 24.04 ship a new enough one; Ubuntu 22.04 does not.
  If yours is older, unpack a release zip from
  github.com/protocolbuffers/protobuf/releases and point the build at it with
  `PROTOC=/path/to/bin/protoc`.

```bash
git clone https://github.com/WSINTRA/sentinalysis.git
cd sentinalysis
cargo build --release
./target/release/sentinel --help     # smoke check
```

Optionally, run the checks first (the same ones run before each commit):

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

Install the hub binary (`sentinel`) and the read service (`sentiread`) on
this machine, and copy `sentinel` to the game server:

```bash
sudo install -m 0755 target/release/sentinel /usr/local/bin/sentinel
sudo install -m 0755 target/release/sentiread /usr/local/bin/sentiread
scp target/release/sentinel <you>@198.51.100.13:/tmp/sentinel
# then on 198.51.100.13:
sudo install -m 0755 /tmp/sentinel /usr/local/bin/sentinel
```

Build the dashboard on any machine with Node 24 or newer (it is static
files, not a server binary):

```bash
cd web && npm ci && npm run build      # produces web/dist
```

On **both** servers, create the service user and config folder
([DEPLOY.md §1](DEPLOY.md#1-build)):

```bash
sudo useradd --system --home /etc/sentinel --shell /usr/sbin/nologin sentinel
sudo install -d -m 0750 -o root -g sentinel /etc/sentinel
```

Copy the repo's `deploy/` folder to the game server as well, for the systemd
unit.

## Stage 2. Hub (203.0.113.10)

1. **Postgres**: create the role and database ([§2.1](DEPLOY.md#21-postgres)).
   Then create the read-only role `sentiread` connects with, including its
   grants and statement timeout ([§8.1](DEPLOY.md#81-read-only-role)).
2. **Environment**: `/etc/sentinel/hub.env` from `deploy/hub.env.example`
   with the real `DATABASE_URL` ([§2.2](DEPLOY.md#22-environment-and-config)),
   and `/etc/sentinel/sentiread.env` from `deploy/sentiread.env.example`
   pointing at the `sentinel_read` role.
3. **Certificate**: nginx already owns port 80 on this server, so use
   `sudo certbot certonly --nginx -d sentinel.example.com`, then
   the deploy hook from [§2.4](DEPLOY.md#24-tls-certificate) with
   `D=/etc/letsencrypt/live/sentinel.example.com`. Run the hook once
   by hand to put the files in place.
4. **Config** `/etc/sentinel/hub.yaml`. This is option A of
   [§7.2](DEPLOY.md#72-hub-dns-tls-http), the hub serving TLS itself (the hub
   has no HTTP side, so there is no `http:` block):

   ```yaml
   hub:
     enabled: true
     grpc_host: 0.0.0.0
     grpc_port: 50051
     retention_days: 90
     metrics_retention_days: 30
     telemetry_retention_days: 90
     tls:
       enabled: true
       cert: /etc/sentinel/tls/fullchain.pem
       key: /etc/sentinel/tls/privkey.pem
   ```
5. **Firewall**: open gRPC to the game server only:
   `sudo ufw allow from 198.51.100.13 to any port 50051 proto tcp`.
6. **Dashboard files and nginx**: put the built `web/dist` at
   `/opt/sentinel/web`, and add the two `server` blocks from
   [§7.2](DEPLOY.md#72-hub-dns-tls-http) (static files plus `/api/` proxied
   to `127.0.0.1:8081`). Then `sudo nginx -t && sudo systemctl reload nginx`.
7. **Start** the hub and the read service:

   ```bash
   sudo cp deploy/systemd/sentinel-hub.service /etc/systemd/system/
   sudo cp deploy/systemd/sentiread.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now sentinel-hub sentiread
   journalctl -u sentinel-hub -u sentiread -f
   ```

   Look for `hub listening grpc=0.0.0.0:50051 tls=true` and
   `sentiread HTTP listening` (on `127.0.0.1:8081`).
8. **Keys** ([§7.3](DEPLOY.md#73-keys)). Each key is printed once, so save it
   as soon as it appears:

   ```bash
   H='set -a; . /etc/sentinel/hub.env;'
   sudo -u sentinel bash -c "$H sentinel hub-key create web-01 --hostname 198.51.100.13 --telemetry-app demo-game"
   sudo -u sentinel bash -c "$H sentinel hub-key create-reader dashboard --telemetry-app demo-game --ops"
   ```

   The first is the daemon's key; the second unlocks the dashboard
   (`--ops` opens the hosts, logs and security sections; `--telemetry-app`
   lists the apps it may read).

Check: `curl -s https://sentinel.example.com/api/v1/health` gives
`{"status":"ok"}`.

## Stage 3. Daemon (198.51.100.13)

1. **Key file**:

   ```bash
   printf 'snt_...\n' | sudo install -m 0600 -o sentinel -g sentinel /dev/stdin /etc/sentinel/daemon.key
   ```

   (with the real daemon key in place of `snt_...`; [§3.2](DEPLOY.md#32-key-and-config))

2. **Config** `/etc/sentinel/daemon.yaml`: the one in
   [§7.4](DEPLOY.md#74-the-game-server-1985110013) as written (`shop.example.com`'s
   logs, `game.example.com` excluded from log watching, the beacon route on
   127.0.0.1:9100 for `https://game.example.com` and `https://www.game.example.com`).
   Change `containers` if you want the app server's Docker logs.
3. **Start**:

   ```bash
   sudo cp deploy/systemd/sentinel-daemon.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now sentinel-daemon
   journalctl -u sentinel-daemon -f
   ```

   Look for `host-log forwarding started` and `telemetry beacon route
   listening`, and no TLS or auth errors. Without Docker, leave
   `containers: []` and drop `/var/lib/docker/containers` from
   `ReadOnlyPaths` in the unit first ([§3.2](DEPLOY.md#32-key-and-config)).

Check: within a minute the dashboard's Hosts page lists the daemon
(`198.51.100.13`) as online.

## Stage 4. nginx on the game server

1. Add the `location = /api/beacon` block from
   [§7.4](DEPLOY.md#74-the-game-server-1985110013) to the game.example.com
   server, and keep `access_log off` there.
2. Make sure `shop.example.com`'s access log uses the `sentinel_combined`
   format (§3.1) if you want its logs analysed.
3. `sudo nginx -t && sudo systemctl reload nginx`.
4. Do **not** open port 9100 in the firewall.

## Stage 5. Verify the whole path (game still off)

Use the `curl` beacon in [§7.5](DEPLOY.md#75-verify). Expect:

- `204` from `https://game.example.com/api/beacon`, and within 30 s the event in
  the insights API and on the dashboard (`https://sentinel.example.com`;
  unlock with the reader key, then open App telemetry → `demo-game`).
- `403` for a wrong `Origin` (a refused beacon is counted on the daemon and
  shown in its journal, not on the dashboard).

The `deploycheck` session from this test shows up in the counts; it is one
fake visit.

## Stage 6. Switch the game on (the game's repository)

The game's sender is already merged into the game's main branch and switched
off. Before switching it on:

- [ ] Settle the consent question in the game's `docs/TELEMETRY_PLAN.md`:
  confirm the PECR statistics exemption is in force, or add a consent choice.
- [ ] Fill in the privacy contact named there.

Then in the game's repository, set `export const STATS = true` in its config,
build and test locally, and deploy as usual. The title screen's privacy
line and the "Share anonymous stats" switch follow that flag on their own.
Within a minute of the deploy, a real visit appears on the dashboard.

To switch it off again: `STATS = false` and deploy. Players can also turn it
off themselves from the menu, with Global Privacy Control, or with `?stats=0`.

## Stage 7. Read service (installed in stage 2)

`sentiread` is the dashboard's API (DEPLOY.md section 8): it was installed
and proxied in stage 2, and every key it serves is scoped by its key row.
For a client or tool that should see only its own app's telemetry, issue a
key with `--telemetry-app` and no `--ops`:

```bash
sudo -u sentinel bash -c 'set -a; . /etc/sentinel/hub.env; \
  sentinel hub-key create-reader client-acme --telemetry-app acme-game'
```

That key can read `/api/v1/telemetry/apps` and `/insights` for `acme-game`
only; the operational routes (hosts, logs, metrics, security) stay `403`.

## Updating later

Build the new binary (stage 1), install it on each server, and
`sudo systemctl restart sentinel-hub` or `sentinel-daemon` (or `sentiread`).
The hub applies any new database migration itself on start. While the hub
restarts, the daemon keeps beacons in memory and sends them once the hub is
back.
