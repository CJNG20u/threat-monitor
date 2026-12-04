<p align="center">
  <img src="public/icon.svg" alt="xLab Threat Monitor logo" width="96" height="96" />
</p>

<h1 align="center">xLab Threat Monitor</h1>

<p align="center"><strong>See the traffic. Understand the threat.</strong></p>

<p align="center">
  Self-hosted, lightweight cybersecurity monitoring for Caddy reverse proxies,
  Linux firewalls, SSH and optional Fail2Ban across multiple VPS servers.
</p>

---

xLab Threat Monitor is a complete self-hosted platform: an approved React PWA
frontend, a FastAPI + SQLite backend, and a read-only Python agent for Debian and
Ubuntu VPS nodes. No paid APIs, cloud databases, Firebase, Supabase, Gemini,
OpenAI or DeepSeek services are used at runtime. Geographic map rendering is
fully local.

## Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Docker installation](#docker-installation)
- [Proxmox LXC installation](#proxmox-lxc-installation)
- [Initial configuration and dashboard authentication](#initial-configuration-and-dashboard-authentication)
- [VPS agent installation](#vps-agent-installation)
- [Server enrollment](#server-enrollment)
- [Caddy log configuration](#caddy-log-configuration)
- [Firewall logging configuration](#firewall-logging-configuration)
- [SSH monitoring](#ssh-monitoring)
- [GeoLite2 setup](#geolite2-setup)
- [WireGuard integration](#wireguard-integration)
- [Caddy mTLS reverse proxy example](#caddy-mtls-reverse-proxy-example)
- [Upgrade instructions](#upgrade-instructions)
- [Backup and restore](#backup-and-restore)
- [Troubleshooting](#troubleshooting)
- [Security considerations](#security-considerations)
- [Uninstallation](#uninstallation)
- [Development and tests](#development-and-tests)

## Features

- **Preserved approved PWA design**: sidebar navigation, dark SOC palette,
  animated threat map, charts, event drawer, privacy mode, fullscreen map,
  zoom controls, VPS markers, filters and installable offline app shell.
- **Real-time world map** driven by stored events. Arcs animate from the
  approximate GeoIP source toward the configured VPS location. Unknown
  locations are never assigned random coordinates.
- **Caddy JSON telemetry**: access and runtime logs, HTTP status, methods, paths,
  latency, TLS version/cipher, explicit client-certificate evidence, rate-limit
  responses and conservative probe classification.
- **Firewall telemetry** for UFW, nftables, iptables and kernel/netfilter logs,
  IPv4 and IPv6, with configurable port-scan pattern detection.
- **SSH telemetry**: failed/successful authentication, invalid usernames,
  connection failures and configurable brute-force thresholds. Passwords and
  keys are never collected.
- **Optional Fail2Ban** ban/unban history. Fail2Ban is never installed or
  modified automatically.
- **Local GeoIP**: MaxMind GeoLite2 Country, City and ASN databases, cached
  lookups, private/reserved IP handling and graceful operation without
  databases. Observed IPs are never sent to third-party services automatically.
- **Multiple VPS servers**: independent enrollment, credential rotation and
  revocation, heartbeat, CPU/RAM/disk/uptime and service status.
- **Defense in depth**: hashed per-agent credentials, authenticated ingestion,
  dashboard authentication, bounded queues, strict schemas, redaction, rate
  limits, request size limits, WebSocket origin validation, non-root containers
  and no published backend port.
- **Demo mode is explicit and local**: simulated events are never sent to or
  stored in the production database. Production outages show an error state.

### Metric semantics

HTTP requests, firewall packets, SSH authentication attempts, mTLS evidence and
Fail2Ban actions remain semantically distinct. See
[docs/METRICS.md](docs/METRICS.md) for exact definitions and the conservative
classification rules.

## Screenshots

Screenshots use clearly labeled demonstration data and are stored under
`docs/screenshots/`.

| Overview | Live map | VPS fleet |
| --- | --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Live map](docs/screenshots/threat-map.png) | ![VPS servers](docs/screenshots/servers.png) |

## Architecture

```text
 Monitored VPS (Debian / Ubuntu)                 Central Proxmox Docker LXC
 ┌───────────────────────────────┐               ┌────────────────────────────────────────┐
 │ Caddy / firewall / sshd       │               │ Caddy (existing mTLS reverse proxy)    │
 │ journald + log files          │               │        │                               │
 │        │ read-only             │  outbound     │        ▼                               │
 │ ┌──────▼────────────────────┐ │  HTTPS / WG   │ ┌────────────────────────────────────┐ │
 │ │ xlab-agent (systemd)      │─┼──────────────▶│ │ frontend Nginx (non-root)          │ │
 │ │ parse → redact → queue    │ │               │ │ /        → React PWA               │ │
 │ │ SQLite offline queue      │ │               │ │ /api/*   → backend:8000            │ │
 │ └───────────────────────────┘ │               │ │ /ws/*    → backend:8000            │ │
 └───────────────────────────────┘               │ └───────────────┬────────────────────┘ │
                                                 │                 ▼                      │
                                                 │ ┌────────────────────────────────────┐ │
                                                 │ │ FastAPI backend                    │ │
                                                 │ │ auth · validation · normalization  │ │
                                                 │ │ GeoIP · analytics · WebSocket      │ │
                                                 │ └───────────────┬────────────────────┘ │
                                                 │                 ▼                      │
                                                 │        SQLite WAL volume                │
                                                 │        GeoLite2 volume (RO)             │
                                                 └────────────────────────────────────────┘
```

The VPS agent only makes outbound connections. No inbound port is required on
monitored servers. It never executes remote commands, modifies firewall rules,
reads arbitrary files or changes Caddy/SSH configuration.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[docs/SECURITY.md](docs/SECURITY.md).

## Requirements

Central host:

- Debian/Ubuntu LXC or VM with Docker Engine 24+ and Docker Compose v2.
- 2 CPU cores, 2 GB RAM and 16 GB storage minimum for the target deployment.
- An existing Caddy reverse proxy with mTLS for the production dashboard.
- Optional local MaxMind GeoLite2 databases.

Monitored VPS:

- Debian 11/12/13 or Ubuntu 22.04/24.04.
- Python 3.9+ (installer installs `python3`, `python3-venv`, `python3-yaml`).
- systemd and journald.
- Read access to the configured log files/groups.
- Outbound HTTPS access to the dashboard (or WireGuard connectivity).

## Docker installation

```bash
git clone https://github.com/CJNG20u/threat-monitor.git
cd threat-monitor

cp .env.example .env
# Edit .env: set PUBLIC_URL, DASHBOARD_PROXY_SECRET, BIND_ADDRESS.
openssl rand -hex 32   # use the output as DASHBOARD_PROXY_SECRET

mkdir -p geoip
# Optional: place GeoLite2-Country.mmdb, GeoLite2-City.mmdb and GeoLite2-ASN.mmdb in ./geoip
# See "GeoLite2 setup" below.

docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8080/health
```

The stack creates:

- `frontend`: unprivileged Nginx serving the PWA and proxying same-origin
  `/api/*` and `/ws/*` to the private backend.
- `backend`: FastAPI/Uvicorn, reachable only on the internal Docker network.
- `xlab-db`: persistent SQLite volume.
- `./geoip`: read-only GeoIP database mount.

The backend port is **never published**. The frontend binds to `127.0.0.1` by
default. Use the existing Caddy server on the same host to terminate mTLS and
proxy to it.

## Proxmox LXC installation

1. Create an **unprivileged** Debian 12/13 LXC with 2 CPU cores, 2 GB RAM and
   16 GB disk.
2. In Proxmox: `Options → Features`, enable `nesting=1` and `keyctl=1`.
3. Install Docker Engine and the Compose plugin inside the container.
4. Clone the repository and follow [Docker installation](#docker-installation).
5. Keep the frontend bound to loopback when Caddy runs in the same LXC. If Caddy
   runs on the Proxmox host, bind to the LXC's WireGuard address, not `0.0.0.0`,
   and restrict the port with the host firewall.

No privileged containers, Docker socket mounts or host filesystem mounts are
used.

## Initial configuration and dashboard authentication

The dashboard is designed to sit behind the existing Caddy mTLS proxy. The
backend does **not** assume that merely being behind a proxy authenticates a
request.

Required flow:

1. Caddy verifies the client certificate (`require_and_verify`).
2. Caddy injects an authenticated identity header (default `X-Xlab-User`).
3. Caddy forwards to the frontend Nginx on loopback/WireGuard.
4. Nginx forwards the identity and adds the shared `DASHBOARD_PROXY_SECRET`.
5. The backend accepts identity only from `TRUSTED_PROXY_CIDRS` and only when
   the shared proxy secret matches. Otherwise it fails closed with 401/403.

Set a long random `DASHBOARD_PROXY_SECRET` in `.env`. Never expose the backend
directly to the internet.

Alternative API-token mode exists for automation (`DASHBOARD_AUTH_MODE=token`,
`DASHBOARD_API_TOKEN=...`), but browser sessions should normally use
`trusted_proxy`. Agent credentials are a separate permission class and cannot
read dashboard analytics or administrative endpoints.

## VPS agent installation

1. In the dashboard open **VPS Servers → Add VPS Server**.
2. Enter name, hostname, public IP, location and collectors.
3. Copy the one-time enrollment token and installation command shown in step 3.
4. On the VPS, copy the repository `agent/` directory or clone the repository.

```bash
sudo ./agent/install.sh \
  --server https://monitor.example.com \
  --enable-caddy --enable-firewall --enable-ssh
```

Supply the token through the environment to avoid shell history:

```bash
XLAB_ENROLLMENT_TOKEN='xlab_enroll_...' sudo -E ./agent/install.sh \
  --server https://monitor.example.com --enable-caddy --enable-firewall --enable-ssh
```

The installer creates:

- system account `xlab-agent` (no shell)
- `/opt/xlab-agent` application and virtual environment
- `/etc/xlab-agent/config.yaml`
- `/etc/xlab-agent/agent.token` (mode 0600)
- `/var/lib/xlab-agent` persistent offsets, journald cursor, bounded queue
- hardened `xlab-agent.service`

Check status:

```bash
systemctl status xlab-agent
sudo -u xlab-agent /opt/xlab-agent/venv/bin/python -m xlab_agent status \
  --config /etc/xlab-agent/config.yaml
```

Read access must be granted to the log sources you enable. The installer adds
`systemd-journal` and `adm` memberships where available. For a Caddy log file
owned by a non-readable group, grant a narrow ACL or add the agent to the Caddy
group:

```bash
sudo usermod -aG caddy xlab-agent
# or:
sudo setfacl -m u:xlab-agent:r /var/log/caddy/access.json
sudo systemctl restart xlab-agent
```

See [docs/AGENT.md](docs/AGENT.md) for every collector, queue limit, retry
behavior and configuration option.

## Server enrollment

- Every server receives a unique ID and a one-time enrollment token (24 h
  default, single use, stored only as a SHA-256 digest).
- Enrollment creates a unique agent bearer credential. The credential is tied
  to the server identity; an agent cannot submit telemetry for another server.
- Use the key icon on a server card to **rotate** a credential. The old agent
  credential is revoked immediately and a new one-time enrollment token is
  shown.
- Use the shield-off icon to **revoke** the credential without deleting history.
- The dashboard never executes installation commands remotely.

## Caddy log configuration

The primary requirement is Caddy JSON telemetry. A recommended file-based
access log:

```caddyfile
{
    servers {
        trusted_proxies static private_ranges
    }
}

monitor.example.com {
    log {
        output file /var/log/caddy/access.json {
            roll_size 50MiB
            roll_keep 10
        }
        format json
    }

    # ... existing site configuration stays unchanged ...
}
```

Caddy runtime logs normally go to journald as JSON when run as `caddy.service`.
The agent reads `caddy.service` by default. You can also write runtime logs to a
file and add it to `collectors.caddy_runtime_files`.

Do not blindly copy this into production: keep your existing Caddyfile and only
add the `log` block. The application never edits your Caddyfile.

The agent extracts: timestamp, remote IP, destination hostname, method, path,
status, response size, duration, protocol, TLS version/cipher and observable
client-certificate information. Query secrets, authorization headers, cookies,
tokens and API keys are redacted before storage.

Classification is conservative:

- 403 is **not** automatically a country restriction.
- 404 is **not** automatically an attack.
- 200 is **not** automatically successful authentication.
- Generic TLS handshake errors are **not** classified as mTLS rejections.
- mTLS rejection is only assigned when runtime/access evidence indicates a
  client-certificate failure.
- Ambiguous records are stored as informational/unknown.

For forwarded-IP handling, the agent trusts `X-Forwarded-For` only when the
direct peer is in the explicitly configured `trusted_proxies` networks. Test
this before enabling it.

See [docs/LOG_COLLECTION.md](docs/LOG_COLLECTION.md).

## Firewall logging configuration

UFW:

```bash
sudo ufw logging low
# Optional: rate-limit repeated connection attempts on a service
sudo ufw limit ssh/tcp
```

UFW writes to `/var/log/ufw.log` through rsyslog, or kernel/journald depending on
distribution. Configure one source:

```yaml
collectors:
  firewall_files: ["/var/log/ufw.log"]
  firewall_engine: "ufw"
  journald:
    firewall_units: []
```

nftables (documented example — review and apply manually, never automated by
this project):

```bash
sudo nft add rule inet filter input \
  limit rate 10/minute burst 20 packets \
  log prefix "xlab-drop " flags all \
  counter drop
```

The kernel log is read from journald:

```yaml
collectors:
  firewall_engine: "nftables"
  journald:
    firewall_units: ["kernel"]
```

iptables example (apply manually with rate limiting):

```bash
sudo iptables -I INPUT -m limit --limit 10/min -j LOG \
  --log-prefix "xlab-drop " --log-level 4
```

The agent extracts source/destination IP, source/destination port, protocol,
interface, action, timestamp and prefix, for IPv4 and IPv6. UFW BLOCK/DROP/
REJECT are blocked; ACCEPT/ALLOW are allowed; ambiguous lines are informational.
Unlogged traffic cannot be counted, and rate-limited logging underrepresents
actual traffic. This is documented in the UI and in docs.

**The agent never flushes, replaces, disables or modifies firewall rules.**

## SSH monitoring

Sources: `/var/log/auth.log`, journald units `ssh.service`/`sshd.service`.
Detected events include failed password, failed publickey, invalid usernames,
successful authentication, maximum-attempt failures and connection failures.
Passwords and private keys are never read or transmitted.

Brute-force thresholds are configurable on the backend:

```env
SSH_BRUTEFORCE_THRESHOLD=8
SSH_BRUTEFORCE_WINDOW_MINUTES=15
```

No IP is ever banned automatically. Optional Fail2Ban ban history is read-only.

## GeoLite2 setup

1. Create a free MaxMind account and generate a license key.
2. Download GeoLite2 Country, City and ASN databases on the central host.

```bash
export MAXMIND_LICENSE_KEY='...'
./scripts/update-geoip.sh ./geoip
docker compose restart backend
```

Expected files:

```text
geoip/GeoLite2-Country.mmdb
geoip/GeoLite2-City.mmdb
geoip/GeoLite2-ASN.mmdb
```

The license key stays in the host environment and is never sent to the frontend
or agent. If databases are missing, ingestion continues and the UI reports that
geolocation is unavailable. Private, loopback, reserved and unknown addresses
receive `XX`/no coordinates and are excluded from map arcs. No coordinates are
invented.

IP reputation is disabled by default (`IP_REPUTATION_ENABLED=false`). The
dashboard contains optional manual links to external IP lookup sites; nothing is
sent unless the operator clicks them.

## WireGuard integration

For a remote Caddy instance:

1. Join the Docker LXC and the Caddy host to the same WireGuard network.
2. Bind the frontend only to the WireGuard address:

   ```env
   BIND_ADDRESS=10.88.0.10   # example WireGuard address
   APP_PORT=8080
   ```

3. Add the WireGuard CIDR to `TRUSTED_PROXY_CIDRS` in `.env` if Caddy connects
   directly to the frontend container network (normally the Docker bridge is
   sufficient).
4. Firewall the port so only the WireGuard peer can reach it.
5. Point Caddy at `http://10.88.0.10:8080` (TLS terminates at Caddy) or use an
   internal HTTPS listener with a private CA.

Agents can use HTTPS with a private CA by setting `tls_ca_file` in their config.
If the Caddy site requires mTLS on `/api/agent/*`, provision a per-agent client
certificate and set `tls_client_cert_file` and `tls_client_key_file`. TLS
certificate and hostname verification are always enabled; there is no option to
disable verification. Alternatively, keep agents on the WireGuard-only internal
endpoint.

## Caddy mTLS reverse proxy example

This preserves an existing mTLS policy while injecting a verified identity and
stripping spoofed client headers:

```caddyfile
monitor.example.com {
    tls {
        client_auth {
            mode require_and_verify
            trust_pool file /etc/caddy/certs/xlab-ca.pem
        }
    }

    @api path /api/* /ws/*
    handle @api {
        # Overwrite any client-supplied identity header.
        header_up X-Xlab-User {http.request.tls.client.subject}
        reverse_proxy 127.0.0.1:8080
    }

    handle {
        header_up X-Xlab-User {http.request.tls.client.subject}
        reverse_proxy 127.0.0.1:8080
    }
}
```

Notes:

- The frontend Nginx adds `DASHBOARD_PROXY_SECRET` itself. Caddy does not need
  to know that secret when both are on the same host.
- If mTLS is not presented, `{http.request.tls.client.subject}` is empty and the
  backend rejects the request. There is no fallback to anonymous access.
- Caddy overwrites `X-Xlab-User`, preventing a client from choosing its own
  identity.
- The backend also validates the peer CIDR and shared secret, so direct access
  to the backend from another container or the host without the secret fails.

## Upgrade instructions

```bash
git pull --ff-only
docker compose build
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:${APP_PORT:-8080}/health
```

SQLite migrations run automatically at backend startup. The named database
volume persists across upgrades. Agent upgrades: re-run `agent/install.sh` with
the same arguments; configuration and queued telemetry are preserved.

## Backup and restore

Create a consistent online backup:

```bash
./scripts/backup.sh
```

Restore:

```bash
./scripts/restore.sh backups/threat-monitor-YYYYMMDDTHHMMSSZ.db
```

Backups contain security telemetry and should be encrypted at rest. See
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `FastAPI Backend Unreachable` | `docker compose ps`, `docker compose logs backend`, backend health. Production never falls back to demo data. |
| `/api/overview` returns 401/403 | Caddy must inject `X-Xlab-User`; verify `DASHBOARD_PROXY_SECRET`, `TRUSTED_PROXY_CIDRS` and that the backend port is not directly exposed. |
| WebSocket disconnects | Caddy/Nginx must forward `Upgrade`/`Connection`; the Origin host must match the public Host. |
| Agent cannot enroll | Token is single-use and expires; create a new enrollment from the server card. Verify HTTPS certificate and `server_url`. |
| No Caddy events | Check the `log` block, file permissions/ACLs, `caddy.service` journald unit, and agent config paths. |
| No firewall events | Check UFW logging, nftables/iptables log rules, journald `kernel` unit and rate limits. Unlogged traffic cannot be counted. |
| GeoIP unknown | Place `.mmdb` files in `./geoip`, restart backend, check `curl .../health` for `geoip.available`. |
| Offline queue grows | Central server unreachable; inspect agent logs and connectivity. Queue is bounded and oldest events are dropped when limits are reached. |

More: [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Security considerations

- Dashboard access is only as strong as the Caddy mTLS policy in front of it.
  The application cannot compensate for an open proxy.
- Privacy mode masks sensitive text in the visible UI and exports, but it is a
  screenshot-protection feature, **not** an authorization boundary.
- API responses and security logs are never cached by the PWA service worker.
- The backend runs non-root, with a read-only root filesystem, no capabilities,
  no Docker socket and no host filesystem mount.
- Agent credentials are scoped to ingestion/heartbeat. Dashboard and admin APIs
  require a separate authentication class.
- Raw logs are redacted; authorization headers, cookies, passwords, session
  tokens, API keys and sensitive query parameters are not stored.
- IP reputation is disabled. GeoIP databases are local. No analytics trackers.
- Containers publish only the frontend port on loopback by default.

See [docs/SECURITY.md](docs/SECURITY.md).

## Uninstallation

```bash
# VPS
sudo ./agent/uninstall.sh          # preserves config and queue
sudo ./agent/uninstall.sh --purge  # removes config, queue and service account

# Central host
docker compose down
docker volume rm threat-monitor_xlab-db   # permanently removes telemetry
rm -rf geoip/*.mmdb
```

Uninstalling never changes Caddy, firewall or SSH configuration.

## Development and tests

```bash
# Frontend
npm ci
npm run lint
npm test
npm run build
npx playwright test        # requires Playwright browsers

# Backend
python3 -m pip install -r backend/requirements.txt -r backend/requirements-dev.txt
(cd backend && python -m pytest)

# Agent
python3 -m pip install -r agent/requirements-dev.txt
(cd agent && python -m pytest)
```

The Playwright suite can be run without host browser dependencies using the
official Playwright image:

```bash
docker run --rm --network host -v "$PWD":/work -w /work \
  -e PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
  mcr.microsoft.com/playwright:v1.65.2-noble npx playwright test
```

Tests use clearly labeled synthetic fixtures only. The production database is
never seeded with demonstration events.

## Limitations

- TLS failures and country-policy denials are only visible when Caddy emits
  explicit evidence. The agent does not guess.
- Firewall logging is inherently lossy when rate-limited; unlogged traffic is not
  counted.
- GeoIP locations are approximate and require local MaxMind databases.
- Fail2Ban support is optional and read-only.
- The central deployment is a single-node SQLite design optimized for a small
  Proxmox LXC; it is not a distributed cluster.
- Agent tests cover Debian/Ubuntu log formats; other distributions may need
  parser fixtures.
