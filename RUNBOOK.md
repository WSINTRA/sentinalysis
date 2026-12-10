# Runbook: the formasimplex hub and the Chore-A-Gry daemon

The order to build and deploy Sentinel v2 for this setup, start to finish.
Each step is short here; the details and the reasons are in
[DEPLOY.md](DEPLOY.md), which this points into.

| Machine | Role |
|---|---|
| formasimplex.com Linode, 139.162.243.48 | **hub**: Postgres, `sentinel --hub`, nginx for `sentinalysis.formasimplex.com` |
| newglobalware.com / choreagry.com server, 172.238.218.13 | **daemon**: one `sentinel --daemon`, watching newglobalware's logs and relaying Chore-A-Gry's beacons |

Nothing is collected from players until the last step (stage 6) flips the
game's `STATS` switch. Stages 1 to 5 can be done and checked with the game
still sending nothing.

## Stage 0. Before you start

- [ ] DNS: an A record `sentinalysis.formasimplex.com → 139.162.243.48`.
  Check: `dig +short sentinalysis.formasimplex.com`.
- [ ] Both servers: `uname -m` gives the same architecture (probably
  `x86_64`). If they do, one binary serves both.
- [ ] A password for the `sentinel` Postgres role, kept somewhere safe.

## Stage 1. Build (on a Linux machine)

The binary has to be built for the servers' OS and architecture. A build on
the Mac Studio is a macOS binary and will not run on the Linodes. Build on
the hub server (or any Linux box with the same architecture) and copy the
result to the game server.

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
git checkout app-telemetry          # or master, once it is merged
cd version2
cargo build --release
./target/release/sentinel --help     # smoke check
```

Optionally, run the checks first (the same ones run before each commit):

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

Install it on this machine, and copy it to the game server:

```bash
sudo install -m 0755 target/release/sentinel /usr/local/bin/sentinel
scp target/release/sentinel <you>@172.238.218.13:/tmp/sentinel
# then on 172.238.218.13:
sudo install -m 0755 /tmp/sentinel /usr/local/bin/sentinel
```

On **both** servers, create the service user and config folder
([DEPLOY.md §1](DEPLOY.md#1-build)):

```bash
sudo useradd --system --home /etc/sentinel --shell /usr/sbin/nologin sentinel
sudo install -d -m 0750 -o root -g sentinel /etc/sentinel
```

Copy the repo's `deploy/` folder to the game server as well, for the systemd
unit.

## Stage 2. Hub (139.162.243.48)

1. **Postgres**: create the role and database ([§2.1](DEPLOY.md#21-postgres)).
2. **Environment**: `/etc/sentinel/hub.env` from `deploy/hub.env.example`
   with the real `DATABASE_URL` ([§2.2](DEPLOY.md#22-environment-and-config)).
3. **Certificate**: nginx already owns port 80 on this Linode, so use
   `sudo certbot certonly --nginx -d sentinalysis.formasimplex.com`, then
   the deploy hook from [§2.4](DEPLOY.md#24-tls-certificate) with
   `D=/etc/letsencrypt/live/sentinalysis.formasimplex.com`. Run the hook once
   by hand to put the files in place.
4. **Config** `/etc/sentinel/hub.yaml`. This is option A of
   [§7.2](DEPLOY.md#72-hub-dns-tls-http), the hub serving TLS itself:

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
     http:
       enabled: true
       host: 127.0.0.1
       port: 8080
       public_url: https://sentinalysis.formasimplex.com
   ```

5. **Firewall**: open gRPC to the game server only:
   `sudo ufw allow from 172.238.218.13 to any port 50051 proto tcp`.
6. **nginx** for the dashboard: the two `server` blocks in
   [§7.2](DEPLOY.md#72-hub-dns-tls-http) ("HTTP (read API and dashboard)").
   Then `sudo nginx -t && sudo systemctl reload nginx`.
7. **Start**:

   ```bash
   sudo cp deploy/systemd/sentinel-hub.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now sentinel-hub
   journalctl -u sentinel-hub -f
   ```

   Look for `hub listening grpc=0.0.0.0:50051 tls=true` and
   `hub HTTP listening http=127.0.0.1:8080`.
8. **Keys** ([§7.3](DEPLOY.md#73-keys)). Each key is printed once, so save it
   as soon as it appears:

   ```bash
   H='set -a; . /etc/sentinel/hub.env;'
   sudo -u sentinel bash -c "$H sentinel hub-key create newglobalware-vps --hostname 172.238.218.13 --telemetry-app choreagry"
   sudo -u sentinel bash -c "$H sentinel hub-key create-reader dashboard"
   ```

   The first is the daemon's key; the second is your dashboard password.

Check: `curl -s https://sentinalysis.formasimplex.com/api/v1/health` gives
`{"status":"ok"}`.

## Stage 3. Daemon (172.238.218.13)

1. **Key file**:

   ```bash
   printf 'snt_...\n' | sudo install -m 0600 -o sentinel -g sentinel /dev/stdin /etc/sentinel/daemon.key
   ```

   (with the real daemon key in place of `snt_...`; [§3.2](DEPLOY.md#32-key-and-config))

2. **Config** `/etc/sentinel/daemon.yaml`: the one in
   [§7.4](DEPLOY.md#74-the-game-server-17223821813) as written (newglobalware's
   logs, choreagry excluded from log watching, the beacon route on
   127.0.0.1:9100 for `https://choreagry.com` and `https://www.choreagry.com`).
   Change `containers` if you want newglobalware's Docker logs.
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

Check: within a minute the dashboard's "Hub and daemons" panel lists
`newglobalware-vps`.

## Stage 4. nginx on the game server

1. Add the `location = /api/beacon` block from
   [§7.4](DEPLOY.md#74-the-game-server-17223821813) to the choreagry.com
   server, and keep `access_log off` there.
2. Make sure newglobalware's access log uses the `sentinel_combined` format
   (§3.1) if you want its logs analysed.
3. `sudo nginx -t && sudo systemctl reload nginx`.
4. Do **not** open port 9100 in the firewall.

## Stage 5. Verify the whole path (game still off)

Use the `curl` beacon in [§7.5](DEPLOY.md#75-verify). Expect:

- `204` from `https://choreagry.com/api/beacon`, and within 30 s the event in
  the insights API and on the dashboard
  (`https://sentinalysis.formasimplex.com/dashboard`; any user name, and the
  reader key as the password).
- `403` for a wrong `Origin`. That refusal shows on the dashboard's edge
  counters within 30 s, even when nothing else is being sent.

The `deploycheck` session from this test shows up in the counts; it is one
fake visit.

## Stage 6. Switch the game on (heatwave repo)

The game's sender is already merged into Chore-A-Gry's main and switched off.
Before switching it on:

- [ ] Settle the consent question in heatwave's `docs/TELEMETRY_PLAN.md`:
  confirm the PECR statistics exemption is in force, or add a consent choice.
- [ ] Fill in the privacy contact named there.

Then in heatwave, set `export const STATS = true` in `executor-wasm/config.js`,
build and test on the Studio, and deploy as usual. The title screen's privacy
line and the "Share anonymous stats" switch follow that flag on their own.
Within a minute of the deploy, a real visit appears on the dashboard.

To switch it off again: `STATS = false` and deploy. Players can also turn it
off themselves from the menu, with Global Privacy Control, or with `?stats=0`.

## Updating later

Build the new binary (stage 1), install it on each server, and
`sudo systemctl restart sentinel-hub` or `sentinel-daemon`. The hub applies
any new database migration itself on start. While the hub restarts, the
daemon keeps beacons in memory and sends them once the hub is back.
