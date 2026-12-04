# Operations

## Start and health

```bash
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:${APP_PORT:-8080}/health
docker compose logs -f backend
```

Container health checks cover the frontend static server and backend
database/GeoIP status. The backend health endpoint is intentionally reachable
only inside the Docker network/health check, not published publicly.

## Environment changes

Edit `.env`, then:

```bash
docker compose up -d
```

Frontend Nginx reads `APP_PORT`, `BACKEND_HOST`, `BACKEND_PORT` and
`DASHBOARD_PROXY_SECRET` at container start. Backend settings read environment
at start. Retention changes can also be saved from the Settings page (stored in
SQLite and applied by the cleanup task).

## Retention and storage

Defaults:

- Event retention: 30 days (`RETENTION_DAYS`; UI choices 7/30/90/180).
- SQLite storage bound: 4096 MB (`DATABASE_MAX_MB`).
- Cleanup interval: 1 hour; batches of 5,000 rows.
- Cleanup pauses while the ingestion writer queue is busy.

When storage is over the bound, the oldest events are deleted in batches. Logs
included in event summaries are already redacted. Backups contain security
telemetry and must be protected.

## Database persistence and restart test

The named volume `xlab-db` holds `/data/db/threat-monitor.db` plus WAL files.
Restarting containers does not delete data:

```bash
docker compose restart
curl -fsS -H 'X-Xlab-User: operator' http://127.0.0.1:${APP_PORT:-8080}/api/servers
```

The backend applies migrations automatically on startup.

## Backup

```bash
./scripts/backup.sh
```

This uses SQLite's online backup API inside the backend, copies the result to
`backups/` and removes the temporary file. For maximum consistency, run during
low ingestion or stop the backend briefly; WAL allows online backup safely.

## Restore

```bash
./scripts/restore.sh backups/threat-monitor-YYYYMMDDTHHMMSSZ.db
```

The script stops the backend, removes stale WAL/SHM files, copies the backup,
and starts the backend again. Verify health and a dashboard read afterwards.

## Upgrade

```bash
git pull --ff-only
docker compose build
docker compose up -d
docker compose ps
```

- The DB volume is untouched.
- Migrations are forward-only; take a backup before major upgrades.
- Agent binaries can be upgraded by re-running `agent/install.sh`; config and
  queued telemetry are preserved.
- GeoIP databases are mounted read-only from `./geoip`; update them with
  `scripts/update-geoip.sh` and restart the backend.

## GeoIP updates

```bash
export MAXMIND_LICENSE_KEY='...'
./scripts/update-geoip.sh ./geoip
docker compose restart backend
```

The backend reports `geoip.available` and per-database status in `/health`.
Missing databases do not stop ingestion.

## Log rotation

SQLite WAL is checkpointed after retention deletes. Docker log rotation is
configured in compose (`max-size: 10m`, `max-file: 3`). Caddy and system logs are
rotated by the host; the agent handles inode changes and journald cursors.

## Resource usage

Target central resources: 2 vCPU, 2 GB RAM, 16 GB disk. Target agent host: 1
vCPU, 1 GB RAM.

Measure:

```bash
docker stats --no-stream
systemctl status xlab-agent
sudo -u xlab-agent /opt/xlab-agent/venv/bin/python -m xlab_agent status \
  --config /etc/xlab-agent/config.yaml
```

In this repository's verification environment (host Docker, no live remote log
volume):

- Backend idle: roughly 35–90 MB RSS, low single-digit CPU.
- Frontend Nginx: roughly 5–15 MB RSS.
- Agent idle: roughly 30 MB RSS, about 1% CPU at a 1 s test polling interval
  (default 2 s is lower) with no backlog.
- SQLite remains small; WAL files checkpoint during retention/maintenance.

These are observations, not guarantees. High Caddy request rates, many
dimensions in analytics, and long retention increase CPU/disk use.

## Troubleshooting matrix

| Problem | Checks |
| --- | --- |
| Backend unhealthy | `docker compose logs backend`; verify `/data/db` volume permissions; check migration errors. |
| Frontend 502 on `/api` | Backend health; Docker DNS; `BACKEND_HOST=backend`, port 8000. |
| 401/403 on dashboard API | Caddy identity header, proxy secret, trusted CIDRs, frontend binding. |
| 401 agent enrollment | Token expired/reused; create a new enrollment token. |
| Agent heartbeat but no events | Collector paths/permissions, journald membership, log format. |
| Queue never drains | Central URL/TLS, agent credential revocation, backend 4xx details in agent logs. |
| WebSocket 403 | Origin/Host mismatch through proxy; ensure `Host $http_host` (compose template) and Caddy preserves Host. |
| PWA stale assets | Service worker caches hashed assets only; hard refresh/clear site data after an upgrade. |
| Database grows unexpectedly | Lower retention, reduce `DATABASE_MAX_MB`, check event volume and duplicate ingestion. |

## Security operations

- Rotate `DASHBOARD_PROXY_SECRET` and restart frontend/backend.
- Rotate agent credentials per server from the VPS card (key icon); re-enroll
  the agent with the new one-time token.
- Revoke a suspected agent credential (shield-off icon). Events are retained.
- Keep the backend unpublished and the frontend bound to loopback/WireGuard.
- Review Caddy's mTLS trust pool and header injection after Caddy changes.
