<h1 align="center">xLab Threat Monitor</h1>

<p align="center">
  <img src="public/icon.svg" width="128" alt="xLab Threat Monitor logo">
</p>

<p align="center"><b>See the traffic. Understand the threat.</b></p>

<p align="center">
  <a href="https://github.com/CJNG20u/threat-monitor/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/CJNG20u/threat-monitor/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/CJNG20u/threat-monitor/actions/workflows/security.yml"><img alt="Security scanning" src="https://github.com/CJNG20u/threat-monitor/actions/workflows/security.yml/badge.svg"></a>
</p>

<p align="center"><a href="#why-xlab-threat-monitor">Why xLab Threat Monitor?</a> · <a href="#features">Features</a> · <a href="#architecture">Architecture</a> · <a href="#install">Install</a> · <a href="#vps-agent-installation">Agents</a> · <a href="#upgrade">Upgrade</a> · <a href="#uninstall">Uninstall</a></p>

xLab Threat Monitor brings your VPS security logs into one self-hosted dashboard. See incoming HTTP requests, firewall blocks, SSH activity and certificate authentication on a live world map. Run the dashboard in a single Docker container and install a lightweight, read-only agent on each monitored server.

No paid runtime APIs, cloud database or external telemetry service required. Local administrator login is built in; Caddy, mTLS, WireGuard and Proxmox are optional deployment choices.

## Screenshots

The following screenshots show demonstration data, not live incidents.

![Overview](docs/screenshots/overview.png)

| Live threat map | VPS servers |
| --- | --- |
| ![Live map](docs/screenshots/threat-map.png) | ![VPS servers](docs/screenshots/servers.png) |

Mobile views at 390 px:

| Mobile overview | Mobile events | Mobile servers |
| --- | --- | --- |
| ![Mobile overview](docs/screenshots/mobile-overview.png) | ![Mobile events](docs/screenshots/mobile-events.png) | ![Mobile servers](docs/screenshots/mobile-servers.png) |

## Why xLab Threat Monitor?

- **See your infrastructure in one place.** Follow observed security events across multiple VPS servers without switching between log files.
- **Keep your data at home.** SQLite storage and optional local GeoLite2 enrichment keep telemetry under your control.
- **Work with the security stack you already have.** Collect Caddy, Linux firewall, SSH and Fail2Ban logs without replacing existing security policies.
- **Monitor without taking control.** Agents read configured logs, queue events offline and send them to the private ingestion endpoint; they do not execute remote commands or change firewall rules.
- **Know what the numbers mean.** Observed requests and blocked events are not automatically confirmed attacks. Missing telemetry is distinct from zero events.

## Features

- 🌍 **Live Threat Map** — Geographic boundaries, animated arcs, heatmaps and local Country, City and ASN enrichment. Unknown locations are not invented.
- 📊 **Overview and analytics** — HTTP requests, allowed and blocked events, source IPs, countries, authentication activity and time-series charts.
- 🛡️ **Caddy and mTLS monitoring** — HTTP status, rate limits, proxy failures, successful certificate-authenticated requests and explicitly marked missing-certificate blocks. Optional runtime rejection monitoring is independent.
- 🔥 **Firewall analytics** — Observed UFW, nftables, iptables and kernel log events.
- 🔐 **SSH and Fail2Ban** — Authentication activity, suspicious patterns and optional ban telemetry.
- 🖥️ **VPS fleet** — Independent agent enrollment, credentials, rotation, revocation, heartbeats and collector health.
- 🔑 **Authentication** — Local administrator login with scrypt, server-side sessions, CSRF protection and rate limiting; optional trusted-proxy mode.
- 🔒 **Private ingestion** — Separate dashboard and agent listeners, authenticated agent credentials and source allowlists.
- ⚡ **Real-time updates** — Authenticated WebSocket streaming with origin validation, bounded queues and reconnect resync.
- 💾 **Local storage** — SQLite WAL, batched writes, retention, storage monitoring and backup/restore tools.
- 📱 **Installable PWA** — Responsive dark dashboard, privacy mode and explicit demonstration mode. Demo events never enter the backend.
- 📲 **Compact mobile dashboard** — A single-screen command center with three-column KPI cards, filters in the navigation drawer, a condensed map with expandable controls, event cards, expandable server diagnostics and safe-area-aware navigation, with the approved desktop and tablet layouts preserved.

See [metric definitions](docs/METRICS.md) for how events are counted.

## TV dashboard

Open the same address on a television and the app switches to a TV layout by
itself. There is nothing extra to install or configure.

- **Remote:** arrows move, OK opens details, Back closes them or returns to
  Overview.
- **Detection:** the TV browser's identity or an Android device with no touch screen.
  Resolution alone is not used, because a 1080p monitor looks the same.
- **A computer connected to a TV** looks like any other computer. Open
  `/?tv=1` once on it; the choice is remembered. `/?tv=0` turns the TV layout
  off and `/?tv=auto` goes back to detection.
- **Full dashboard** at the bottom right opens the normal layout until the app
  is closed.

## Documentation

| Getting started | Operations and security |
| --- | --- |
| [Quickstart](QUICKSTART.md) | [Security policy](SECURITY.md) |
| [Agent guide](docs/AGENT.md) | [Production readiness](PRODUCTION_READINESS.md) |
| [Caddy integration](docs/CADDY.md) | [Operations](docs/OPERATIONS.md) |
| [Log collection](docs/LOG_COLLECTION.md) | [Upgrade guide](docs/UPGRADING.md) |
| [Architecture](docs/ARCHITECTURE.md) | [Performance](docs/PERFORMANCE.md) |
| [Contributing](CONTRIBUTING.md) | [Licensing](LICENSING.md) |

## Architecture

```text
 Monitored VPS (Debian / Ubuntu)                 Proxmox Docker LXC (single app)
 ┌───────────────────────────────┐               ┌────────────────────────────────────────┐
 │ Caddy / firewall / sshd       │               │ Existing external Caddy                │
 │ journald + log files          │               │ public HTTPS + mTLS + geo policy       │
 │        │ read-only             │  outbound     │        │ private WireGuard             │
 │ ┌──────▼────────────────────┐ │  HTTPS / WG   │        ▼                               │
 │ │ xlab-agent (systemd)      │─┼──────────────▶│ ┌────────────────────────────────────┐ │
 │ │ parse → redact → queue    │ │               │ │ FastAPI + React PWA (non-root)     │ │
 │ │ SQLite offline queue      │ │               │ │ /        React PWA/static assets   │ │
 │ └───────────────────────────┘ │               │ │ /api/*   REST API                  │ │
 └───────────────────────────────┘               │ │ /ws/*    WebSocket                 │ │
                                                 │ │ /health  liveness                  │ │
                                                 │ │ /ready   readiness                 │ │
                                                 │ └───────────────┬────────────────────┘ │
                                                 │                 ▼                      │
                                                 │        SQLite WAL volume                │
                                                 │        GeoLite2 volume (RO)             │
                                                 └────────────────────────────────────────┘
```

Agents only make outbound connections. They never execute remote commands,
modify firewall rules, read arbitrary files, change Caddy/SSH configuration or
listen on a port. See [docs/AGENT.md](docs/AGENT.md) and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Security trust boundary

The application never converts an identity header into authentication unless all
of these are true:

1. The actual TCP peer is one of the exact addresses in
   `TRUSTED_PROXY_ADDRESSES` (`/32` or `/128`, never broad Docker/WireGuard
   subnets).
2. `X-Xlab-Proxy-Secret` exactly matches the configured
   `DASHBOARD_PROXY_SECRET` using constant-time comparison.
3. Caddy has supplied a non-empty `X-Xlab-User` identity derived from the
   verified client certificate.
4. The request reaches the app through the private dashboard listener.

`X-Forwarded-For` and other client-supplied forwarding headers are never used to
decide trust. Caddy must overwrite or remove client-supplied `X-Xlab-User` and
`X-Xlab-Proxy-Secret` headers.

Agent ingestion is a separate boundary:

- Agent endpoints require a per-server bearer credential.
- Agent credentials cannot call dashboard, analytics, settings, server-management
  or WebSocket endpoints.
- Agent requests are restricted to `AGENT_ALLOWED_ADDRESSES`.
- Do not proxy `/api/agent/*` publicly. The dashboard listener also returns 404
  for these routes.
- The agent listener (`AGENT_BIND_ADDRESS:AGENT_PORT`, container `8001`) is
  isolated from the dashboard listener and must remain private.

## Requirements

Central host:

- Debian/Ubuntu LXC/VM with Docker Engine and Docker Compose v2.
- 2 CPU cores, 2 GB RAM, 16 GB storage recommended.
- Optional external Caddy/authenticated proxy with HTTPS or mTLS, if you choose
  `trusted_proxy` mode. Standalone local auth needs only the app listener.
- Optional local MaxMind GeoLite2 Country, City and ASN databases.

Monitored VPS:

- Debian 11/12/13 or Ubuntu 22.04/24.04.
- Python 3.9+, systemd, journald.
- Read access to configured logs and outbound access to the private ingestion
  listener (WireGuard recommended).
- No inbound port, Docker or unrestricted sudo required.

## Deployment checklist

- [ ] Provision a Linux VM/LXC or host with Docker (Proxmox is optional).
- [ ] Clone the repository and copy `.env.example` to `.env`.
- [ ] Choose `DASHBOARD_AUTH_MODE=local` (standalone) or `trusted_proxy`.
- [ ] For local mode, complete first-run setup with the token from
      `docker compose exec app cat /data/db/setup-token`, or set
      `DASHBOARD_SETUP_TOKEN`.
- [ ] For trusted-proxy mode, generate `DASHBOARD_PROXY_SECRET` and set exact
      `TRUSTED_PROXY_ADDRESSES`.
- [ ] Set `BIND_ADDRESS` to loopback or the intended private/LAN address.
- [ ] Set `AGENT_BIND_ADDRESS`/`AGENT_PORT` and `AGENT_ALLOWED_ADDRESSES` for the
      private agent listener.
- [ ] Restrict the dashboard and agent ports with the host firewall.
- [ ] Optionally install GeoLite2 databases in `./geoip`.
- [ ] Run `docker compose up -d --build` and verify `/ready`.
- [ ] Create each VPS server entry and install the agent.
- [ ] Configure Caddy/firewall/SSH log sources on each VPS.
- [ ] Verify events, analytics, WebSockets, login/logout and privacy mode.

## Install

### Docker deployment

```bash
git clone https://github.com/CJNG20u/threat-monitor.git
cd threat-monitor
cp .env.example .env

# Edit .env with your binding addresses. Local auth needs no proxy secret.
mkdir -p geoip   # optional GeoLite2 mount
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8000/ready
```

Alternatively use a published release image from GHCR (when a release is
approved) by replacing the Compose `build:` block with:
`image: ghcr.io/cjng20u/threat-monitor:<version>`. Images are built for
`linux/amd64` and `linux/arm64` from release tags.

On first start, complete setup with
`docker compose exec app cat /data/db/setup-token` and open the dashboard. The
application image is a multi-stage build: Node builds the committed React PWA,
then the compiled assets are copied into the Python runtime image. FastAPI
serves the PWA shell, hashed assets, PWA manifest/service worker/icons, REST API,
WebSocket endpoint, `/health` and `/ready` on the dashboard listener. A second
private listener serves only agent routes.

One persistent volume `xlab-db` stores SQLite. `./geoip` is mounted read-only.

## Proxmox LXC installation

Create an unprivileged Debian 12/13 LXC with 2 cores, 2 GB RAM and 16 GB disk.
On the Proxmox host:

```bash
pct set <CTID> --features nesting=1,keyctl=1
```

Inside the LXC:

```bash
apt update
apt install -y ca-certificates curl gnupg git
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  > /etc/apt/sources.list.d/docker.list
apt update
apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

git clone https://github.com/CJNG20u/threat-monitor.git
cd threat-monitor
cp .env.example .env
mkdir -p geoip
```

Then configure and start as described below.

## Secret generation and configuration

Generate secrets without printing them into application logs:

```bash
openssl rand -hex 32
# or
python3 -c 'import secrets; print(secrets.token_urlsafe(48))'
```

For standalone local authentication, no proxy secret is required. On first
start, read the one-time setup token with
`docker compose exec app cat /data/db/setup-token` (or set
`DASHBOARD_SETUP_TOKEN`). For `trusted_proxy` mode, set
`DASHBOARD_PROXY_SECRET` to a generated value; startup fails if it is missing, a
documented placeholder, too short or too low-diversity.
`DASHBOARD_AUTH_MODE=disabled` is refused outside tests.

Important settings:

| Variable | Purpose |
| --- | --- |
| `BIND_ADDRESS` / `APP_PORT` | Dashboard listener. Loopback by default. |
| `AGENT_BIND_ADDRESS` / `AGENT_PORT` | Separate private agent ingestion listener. |
| `PUBLIC_URL` | Public dashboard origin. |
| `AGENT_PUBLIC_URL` | Private agent ingestion origin used in install commands. |
| `DASHBOARD_AUTH_MODE` | `local` (default), `trusted_proxy`, or `token` for automation. |
| `DASHBOARD_SETUP_TOKEN` | Optional one-time first-run token. Otherwise `/data/db/setup-token`. |
| `SESSION_TTL_HOURS` | Absolute local session lifetime, default 24 hours. |
| `SESSION_IDLE_MINUTES` | Local session idle timeout, default 60 minutes. |
| `DASHBOARD_PROXY_SECRET` | Proxy-injected shared secret; required only in trusted_proxy mode. |
| `TRUSTED_PROXY_ADDRESSES` | Exact Caddy source IPs, `/32` or `/128` only. |
| `AGENT_API_ENABLED` | Enables the private agent API. |
| `AGENT_ALLOWED_ADDRESSES` | Explicit private agent source addresses/networks. |
| `RETENTION_DAYS` | Event retention, default 30. |
| `DATABASE_MAX_MB` | SQLite storage bound; WAL is included. |
| `MAX_EVENT_BYTES` | Per-event ingestion limit. |
| `VACUUM_ENABLED` | Rare low-ingestion space reclamation. |

`.env` is ignored by Git. Docker secrets/protected environment files can be used
instead of a plain `.env`; mount the secret into the container through your
chosen secret mechanism and set the environment variable.

## External Caddy integration

Caddy remains outside this Compose stack. It terminates public TLS, requires
client certificates, applies geographic policy and forwards only the dashboard
to the app. It must not proxy `/api/agent/*`.

The following is an integration excerpt, not a complete security policy. Do not deploy it as a standalone Caddyfile: retain your existing certificate enforcement, revocation, geographic restrictions and narrowly scoped PWA exceptions.

```caddyfile
monitor.example.com {
    tls {
        client_auth {
            # Keep your existing mode/CRL/trust policy. verify_if_given is shown
            # because PWA GET/HEAD exceptions must remain usable without a cert.
            mode verify_if_given
            trust_pool file /etc/caddy/certs/xlab-ca.pem
        }
    }

    # Boolean marker only; the subject is used only by the matcher and is
    # never logged. No certificate fingerprint/serial is collected.
    vars xlab_mtls_authenticated "false"
    @client_cert expression {http.request.tls.client.subject} != ""
    vars @client_cert xlab_mtls_authenticated "true"
    log_append xlab_mtls_authenticated {http.vars.xlab_mtls_authenticated}

    # Optional missing-client-certificate marker. Keep existing PWA and
    # geographic policy matchers out of this matcher. The early "<" form is
    # required so the marker is logged before abort.
    # log_append @unauthenticated_non_pwa <xlab_mtls_missing true
    # abort @unauthenticated_non_pwa

    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        -Server
    }

    # Agent ingestion is private-only; never proxy it through the public site.
    @agent path /api/agent/*
    handle @agent {
        respond 404
    }

    handle {
        reverse_proxy <APP_WIREGUARD_IP>:8000 {
            # Overwrite any client-supplied identity/secret values.
            header_up X-Xlab-User {http.request.tls.client.subject}
            header_up X-Xlab-Proxy-Secret {$XLAB_PROXY_SECRET}
            header_up X-Forwarded-Proto {scheme}
        }
    }
}
```

Notes:

- `XLAB_PROXY_SECRET` is a Caddy environment variable containing the same value
  as `DASHBOARD_PROXY_SECRET`. Do not put the literal secret in the Caddyfile.
- Caddy overwrites both headers, so a client cannot choose its identity.
- If `{http.request.tls.client.subject}` is empty, the backend rejects the
  request. There is no anonymous fallback.
- WebSocket upgrades work through `reverse_proxy` with no extra directive.
- Set `TRUSTED_PROXY_ADDRESSES` to the exact source IP Caddy uses. If Caddy is
  remote over WireGuard, use the actual TCP peer seen by the backend; routing or NAT may change it. If Caddy connects to
  a Docker-published loopback port on the same host, find the bridge gateway
  source in `docker compose logs app` and list that exact `/32`.
- Bind the dashboard to the WireGuard address or loopback, never `0.0.0.0`.
- HSTS belongs at Caddy; the app does not set it for HTTP listeners.

See [docs/CADDY.md](docs/CADDY.md) for the complete privacy-safe Caddy filter,
PWA GET/HEAD exception handling, CRL/geographic policy preservation, trusted-peer
discovery and firewall restrictions. Enable `caddy_mtls_success_monitoring` and
`caddy_mtls_missing_monitoring` on the agent only after the access-log markers
are verified. Missing-certificate monitoring does not require runtime logging.
Runtime-derived rejection monitoring is optional and independent. A test-only Caddy fixture is available at
`tests/integration/caddy_trust_test.sh`; it is not part of production.

## WireGuard networking and firewall rules

Recommended layout:

- Caddy reaches the app's dashboard listener over WireGuard.
- Agents reach only the separate agent listener over WireGuard.
- Public internet reaches only Caddy's HTTPS port.
- No database, backend, or agent port is exposed publicly.

Example nftables policy (review and apply manually; this project never modifies
your firewall):

```bash
# Dashboard listener: only the Caddy WireGuard address
nft add rule inet filter input ip saddr <CADDY_WIREGUARD_IP> tcp dport 8000 accept
nft add rule inet filter input tcp dport 8000 drop

# Agent listener: only the monitoring WireGuard subnet
nft add rule inet filter input ip saddr <MONITORING_WG_CIDR> tcp dport 8001 accept
nft add rule inet filter input tcp dport 8001 drop
```

These INPUT rules are illustrative for host listeners only. Docker-published ports can traverse forwarding chains instead; enforce equivalent restrictions in the Docker forwarding path or upstream firewall and test from an unauthorized host. Replace the example addresses with your actual private addresses. Do not expose
`AGENT_PORT` through Caddy or the public firewall.

## VPS agent installation

1. Open **VPS Servers → Add VPS Server**.
2. Enter the server details and collectors.
3. Copy the one-time enrollment token and installation command.
4. On the VPS:

```bash
git clone https://github.com/CJNG20u/threat-monitor.git
cd threat-monitor

XLAB_ENROLLMENT_TOKEN='xlab_enroll_...' sudo -E ./agent/install.sh \
  --server https://<private-agent-endpoint> \
  --enable-caddy --enable-firewall --enable-ssh
```

Use the private agent ingestion endpoint, not the public dashboard Caddy site:
the dashboard Caddy must return 404 for `/api/agent/*`. If that private listener
is plain HTTP over WireGuard, pass `--allow-insecure-http` (explicit opt-in) or
configure a private-CA HTTPS endpoint. TLS verification cannot be disabled.

The installer creates a no-shell `xlab-agent` account, installs the Python
package under `/opt/xlab-agent`, sets `PYTHONPATH`, creates
`/etc/xlab-agent/config.yaml` (0640), `/etc/xlab-agent/agent.token` (0600),
`/var/lib/xlab-agent`, and a hardened systemd unit. It auto-detects common
Caddy, SSH and firewall logs and grants only the corresponding log groups. It is
idempotent and preserves configuration, credentials, offsets and queued events.

Check:

```bash
systemctl status xlab-agent
sudo -u xlab-agent env PYTHONPATH=/opt/xlab-agent \
  /opt/xlab-agent/venv/bin/python -m xlab_agent status \
  --config /etc/xlab-agent/config.yaml
```

Read permissions:

```bash
sudo usermod -aG caddy xlab-agent
sudo usermod -aG adm xlab-agent
sudo usermod -aG systemd-journal xlab-agent
sudo setfacl -m u:xlab-agent:r /var/log/caddy/access.json
```

The agent never changes Caddy, SSH or firewall configuration.

## Agent upgrades

Upgrade from a pinned repository revision or verified package, then re-run:

```bash
git fetch --tags
git checkout <pinned-release-tag>
sudo ./agent/install.sh --server https://<private-agent-endpoint> \
  --enable-caddy --enable-firewall --enable-ssh
sudo systemctl restart xlab-agent
```

Do not pipe mutable remote scripts into root shells. Review the installer first.
Configuration, credentials, offsets and the local queue are preserved.

## Caddy log configuration

Add only a log block to the existing site; do not replace your Caddyfile:

```caddyfile
monitor.example.com {
    log {
        output file /var/log/caddy/access.json {
            roll_size 50MiB
            roll_keep 10
        }
        format json
    }
}
```

For the privacy-safe filter that removes authorization/cookies, certificate
subject/serial/fingerprint fields and all query parameters, use the exact
configuration in [docs/CADDY.md](docs/CADDY.md). Runtime JSON logs normally go
to journald under `caddy.service`; the agent reads that unit by default. Do not
enable debug/verbose logging unless needed; request bodies are not collected.

The parser extracts method/path/status/size/duration/protocol/TLS information,
client-certificate evidence, 429 rate limiting, 401 authentication failures,
502/503/504 reverse-proxy failures and conservative suspicious path patterns. It
only reports a country restriction when Caddy runtime evidence explicitly says a
geographic policy denied the request. 

### mTLS telemetry requirements

Successful client-certificate evidence comes from the top-level Caddy access-log
marker `xlab_mtls_authenticated=true`; no certificate subject, fingerprint or
serial is logged or consumed. Missing-client-certificate blocks require both the
top-level `xlab_mtls_missing=true` marker and `status=0`. Status 0 alone, HTTP
403, 495/496, generic TLS errors and absent success markers are never treated as
missing certificates. Permitted unauthenticated PWA requests and geographic
denials must not carry the missing marker.

Caddy runtime logs are optional and are parsed through an allowlist; raw runtime
messages, certificate subjects, serial numbers, JWTs, query parameters, cookies
and authorization headers are never stored or transmitted. The dashboard shows
`No telemetry` for mTLS when the relevant access/runtime collector is disabled,
unavailable or stale, and zero only when active monitoring observed no events. See [docs/CADDY.md](docs/CADDY.md).

See [docs/LOG_COLLECTION.md](docs/LOG_COLLECTION.md).

## Firewall logging configuration

UFW:

```bash
sudo ufw logging low
```

nftables, rate-limited example (apply manually after review):

```bash
sudo nft add rule inet filter input \
  limit rate 10/minute burst 20 packets \
  log prefix "xlab-drop " flags all \
  counter drop
```

Agent:

```yaml
collectors:
  firewall_engine: "nftables"
  journald:
    firewall_units: ["kernel"]
```

UFW file source:

```yaml
collectors:
  firewall_files: ["/var/log/ufw.log"]
  firewall_engine: "ufw"
```

iptables example:

```bash
sudo iptables -I INPUT -m limit --limit 10/min -j LOG \
  --log-prefix "xlab-drop " --log-level 4
```

Firewall statistics represent observed logged traffic, not necessarily all
network traffic. Rate-limited logging underrepresents actual traffic. The agent
never installs, flushes, replaces or disables firewall rules.

## SSH monitoring

Sources: `/var/log/auth.log` and journald `ssh.service`/`sshd.service`. Detected:
failed password/publickey/keyboard-interactive authentication, invalid users,
successful authentication, maximum attempts and connection failures. Passwords
and private keys are never collected. No automatic banning is performed.

Thresholds:

```env
SSH_BRUTEFORCE_THRESHOLD=8
SSH_BRUTEFORCE_WINDOW_MINUTES=15
```

Fail2Ban is optional and read-only: install/configure it separately, then point
the agent at `/var/log/fail2ban.log` or `fail2ban.service`.

## GeoLite2 setup and updates

```bash
export MAXMIND_LICENSE_KEY='...'
./scripts/update-geoip.sh ./geoip
```

The script validates archives, atomically replaces databases and writes
`geoip/.last-update`. The app reloads changed files automatically (default every
300 seconds) without a restart. `/health` and `/ready` expose GeoIP
availability/age; `/api/system/status` exposes the same. Missing databases are
degraded functionality, not an ingestion blocker.

Credentials stay on the central host. No observed IP is sent to MaxMind or any
other external service. Unknown/private/reserved IPs remain `XX` with no
coordinates and are excluded from map arcs.

Optional daily schedule:

```cron
15 3 * * * cd /opt/threat-monitor && MAXMIND_LICENSE_KEY="$(cat /etc/xlab/maxmind.key)" ./scripts/update-geoip.sh ./geoip >>/var/log/xlab-geoip.log 2>&1
```

Protect `/etc/xlab/maxmind.key` with mode 0600 and do not put it in Git.

## Database, retention and storage

SQLite uses WAL mode on the `xlab-db` volume. Retention defaults to 30 days.
Cleanup runs hourly in batches only after the ingestion writer is quiet. Deleting
rows does not immediately shrink the database file; WAL checkpoints and a rare,
low-ingestion `VACUUM` are used for space reclamation. `VACUUM_ENABLED=false`
disables that optional maintenance.

`GET /api/system/status` (dashboard-authenticated) reports database size, event
count, oldest/latest event, retention, available storage, last cleanup and
warnings. Storage limits include SQLite/WAL/SHM via the reported size.

## Backup and restore

Backups use SQLite's online backup API, validate integrity, and apply retention:

```bash
BACKUP_RETENTION_DAYS=30 ./scripts/backup.sh
```

Restore validates the backup before stopping the app and keeps a pre-restore copy:

```bash
./scripts/restore.sh backups/threat-monitor-YYYYMMDDTHHMMSSZ.db
```

Back up these separately:

- `.env` (contains secrets; store encrypted).
- `./geoip` (or re-download via the update script).
- Your external Caddyfile/certificates/trust pool.

The database contains hashed agent credentials, not plaintext tokens. Treat
backups as sensitive security telemetry and encrypt them.

## Upgrade

```bash
git pull --ff-only
docker compose build
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:8000/ready
```

Migrations run automatically; the `xlab-db` volume persists. Take a validated
backup before major upgrades. Agent upgrades are described above.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Setup token missing | Read `/data/db/setup-token` or set `DASHBOARD_SETUP_TOKEN`; the file is deleted after setup. |
| Login page loops / cookie not stored | Use HTTPS, or set `SESSION_COOKIE_SECURE=false` only for trusted plain HTTP. |
| Lost local admin password | `docker compose exec -e XLAB_ADMIN_PASSWORD='...' app python -m app reset-password --username admin` |
| `DASHBOARD_PROXY_SECRET must be set` | Trusted-proxy mode requires a strong secret; local mode does not. |
| Dashboard returns 403 in proxy mode | `TRUSTED_PROXY_ADDRESSES` must equal Caddy's actual peer address; Caddy must inject the proxy secret. |
| Dashboard returns 401 | No local session, or trusted proxy produced no identity header. |
| WebSocket rejected | Origin Host must match Caddy public Host; Caddy must inject identity/secret. |
| Agent 403 | Agent source is not in `AGENT_ALLOWED_ADDRESSES`; do not proxy agents through Caddy. |
| Agent 401 | Enrollment token expired/used or agent credential revoked. |
| No Caddy telemetry | Check Caddy log block, file ACL/group, `caddy.service`, agent collector warnings. |
| No firewall telemetry | Check UFW logging or nftables/iptables rate-limited log rule and journald `kernel`. |
| GeoIP unavailable | Put `.mmdb` files in `./geoip`; check `/ready` and `/api/system/status`. |
| Queue grows | Central server unreachable; inspect agent status and WireGuard/TLS connectivity. |
| PWA stale | Service worker no longer serves hashed assets with incompatible HTML; hard refresh/clear site data after upgrade. |

More: [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Production readiness and limitations

This repository is prepared for a first public self-hosted release but is not
declared production-ready until the open items in
[PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) are resolved. The dashboard
reports observed telemetry, not confirmed attacks. Rate-limited or unlogged
traffic is absent. GeoIP is approximate. mTLS evidence depends on the configured
Caddy markers and a fresh agent heartbeat. Read
[docs/METRICS.md](docs/METRICS.md) before using counts in an incident report.

## Security limitations

- Standalone local auth depends on a strong administrator password, TLS or a
  trusted private network, and host/firewall restrictions. There is no MFA or
  self-service password reset yet.
- In trusted-proxy mode, dashboard security depends on the external proxy and
  network restrictions. If the proxy secret and identity header leak and the port
  is directly reachable, the surrounding network policy has failed.
- The agent listener must never be exposed publicly; the app isolates its routes
  but does not replace host firewall policy.
- Privacy mode is a screenshot-protection feature, not an authorization boundary.
- Firewall logs are incomplete when rate-limited; unlogged traffic cannot be
  counted.
- GeoIP is approximate and database-dependent.
- No automatic IP banning or active response is performed.
- The platform is a single-node SQLite design, not a distributed cluster.

See [docs/SECURITY.md](docs/SECURITY.md) and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Uninstall

```bash
# VPS
sudo ./agent/uninstall.sh          # preserve config/queue
sudo ./agent/uninstall.sh --purge  # remove config/queue/service account

# Central host
docker compose down
# Optional permanent data deletion (back up first):
# docker volume rm threat-monitor_xlab-db
# rm -f geoip/*.mmdb
```

Uninstallation never changes Caddy, firewall or SSH configuration.

## Development and tests

```bash
# Frontend
npm ci
npm run lint
npm test
npm run build
npx playwright test

# Backend
python3 -m pip install -r backend/requirements.txt -r backend/requirements-dev.txt
(cd backend && python -m pytest)

# Agent
python3 -m pip install -r agent/requirements-dev.txt
(cd agent && python -m pytest)

# Caddy trust-boundary regression (temporary test container only)
DASHBOARD_PROXY_SECRET=... docker compose build
XLAB_IMAGE=threat-monitor-app:latest ./tests/integration/caddy_trust_test.sh
```

The Playwright browser suite can run in the official Playwright image when host
browser libraries are unavailable:

```bash
docker run --rm --network host -v "$PWD":/work -w /work \
  -e PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
  mcr.microsoft.com/playwright:v1.65.2-noble npx playwright test
```

Tests use labeled synthetic fixtures only. Production never seeds the database
with demonstration events.
