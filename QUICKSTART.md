# Quickstart

This is the shortest supported path to a standalone self-hosted xLab Threat
Monitor deployment. Docker Compose, local administrator authentication and the
bundled PWA are sufficient. Caddy, WireGuard, Proxmox, Cloudflare, mTLS and
MaxMind are optional.

## 1. Requirements

- Linux host, Docker Engine 24+ with Compose v2
- 1 vCPU and 1 GB RAM minimum; 2 vCPU / 2 GB recommended for sustained ingestion
- A persistent `xlab-db` volume (created by Compose)
- Ports `8000` (dashboard) and `8001` (agents) reachable only from trusted
  networks. Both bind to loopback by default.

## 2. Start the service

```bash
git clone https://github.com/CJNG20u/threat-monitor.git
cd threat-monitor
cp .env.example .env
# Edit .env. At minimum review BIND_ADDRESS, APP_PORT and AGENT_BIND_ADDRESS.
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8000/ready
```

For a direct LAN deployment, set `BIND_ADDRESS` to a private address rather than
`0.0.0.0`. If you expose the dashboard publicly, put it behind an authenticated
reverse proxy or a private network. The agent listener must never be exposed to
the public internet.

## 3. Complete first-run setup

With `DASHBOARD_AUTH_MODE=local` (the default), the first launch creates a
one-time setup token:

```bash
docker compose exec app cat /data/db/setup-token
```

Open `http://<host>:8000`, paste the setup token, and create the first
administrator. Production defaults to Secure session cookies. For trusted
plain-HTTP access on loopback/LAN, set `SESSION_COOKIE_SECURE=false`; use HTTPS
for any other deployment. The setup token is deleted after success. Alternatively set
`DASHBOARD_SETUP_TOKEN` in `.env` before first start.

The administrator password is stored as a salted scrypt hash. Sessions are
opaque, HttpOnly, SameSite=Lax cookies backed by hashed server-side records.
Mutating requests require a CSRF token.

For headless recovery or automation, create/reset an administrator without the
wizard (never put the password in process arguments):

```bash
docker compose exec -e XLAB_ADMIN_PASSWORD='<new-strong-password>' app   python -m app reset-password --username admin
```

## 4. Register a server and enroll an agent

1. Sign in and open **VPS Servers**.
2. Add a server. The one-time enrollment token and install command are shown
   once.
3. On the monitored Linux host:

```bash
XLAB_ENROLLMENT_TOKEN='<one-time-token>' \
  sudo -E ./agent/install.sh --server https://<dashboard-or-agent-endpoint>
```

The installer detects common Caddy, SSH and firewall logs, grants only the
groups needed for detected collectors, installs the agent package into a venv,
and starts `xlab-agent`. Use `--enable-caddy`, `--enable-firewall` or
`--enable-ssh` to force a collector, or `--no-auto-detect` to grant no optional
groups.

Check status:

```bash
systemctl status xlab-agent
sudo -u xlab-agent env PYTHONPATH=/opt/xlab-agent \
  /opt/xlab-agent/venv/bin/python -m xlab_agent status \
  --config /etc/xlab-agent/config.yaml
```

## 5. Optional GeoIP

GeoIP is optional. Without databases, events retain their source IP and country
fields remain unknown; coordinates are never invented.

```bash
MAXMIND_LICENSE_KEY='<your-key>' ./scripts/update-geoip.sh ./geoip
docker compose restart app
```

The backend reloads changed databases automatically. Do not commit MaxMind
databases or the license key.

## 6. Reverse proxy and mTLS (optional)

The application does not require Caddy. When you do use it:

- Keep dashboard and agent listeners on separate ports.
- Never proxy `/api/agent/*` on the public dashboard listener.
- Configure TLS and authentication at the proxy.
- Use `DASHBOARD_AUTH_MODE=trusted_proxy` only when the proxy injects a verified
  identity and holds `DASHBOARD_PROXY_SECRET`.
- Keep the proxy peer in `TRUSTED_PROXY_ADDRESSES` as an exact `/32` or `/128`.

See [docs/CADDY.md](docs/CADDY.md) for a privacy-safe example. It is illustrative;
review and apply changes manually.

## 7. Backup before upgrades

```bash
./scripts/backup.sh
docker compose pull   # image-based installations
docker compose up -d
```

Restore with `./scripts/restore.sh backups/<file>.db`. Backups contain security
telemetry and should be encrypted at rest.

## Troubleshooting

```bash
docker compose logs --tail=200 app
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/ready
```

If setup is required but the token is missing, restart the container while no
administrator exists and read `/data/db/setup-token` again, or set
`DASHBOARD_SETUP_TOKEN` before restarting.
