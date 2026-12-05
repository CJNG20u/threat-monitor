# Operations

## Start and health

```bash
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/ready
docker compose logs -f app
```

`/health` is liveness. `/ready` verifies database availability, writer
initialization and application startup. Missing GeoIP databases are reported as
degraded functionality but do not block ingestion.

## Configuration changes

Edit `.env`/secret storage, then:

```bash
docker compose up -d
```

In local auth mode, complete first-run setup with the token from
`docker compose exec app cat /data/db/setup-token` (or `DASHBOARD_SETUP_TOKEN`).
In trusted-proxy mode, startup fails if `DASHBOARD_PROXY_SECRET` is missing, a
placeholder, too short or low-diversity, or if trusted proxy addresses are broad
or malformed. Authentication cannot be disabled in production.

## Retention and storage

Defaults: 30 days, 4096 MB database limit, hourly cleanup in 5,000-row batches.
Cleanup waits for the writer queue to be quiet. Deleting rows does not shrink the
SQLite file; WAL checkpoints and a rare `VACUUM` (default at most once per day,
low-ingestion only) reclaim space. Set `VACUUM_ENABLED=false` to disable full
vacuum.

Dashboard-authenticated `GET /api/system/status` returns database size, event
count, oldest/latest event, retention days, storage limit, available storage, last
cleanup and warnings. `/ready` reports GeoIP status/age.

Run one bounded maintenance pass on demand (dashboard write authentication and
CSRF required in local mode):

```bash
curl -fsS -X POST http://127.0.0.1:8000/api/system/maintenance
```

## Backup

```bash
BACKUP_RETENTION_DAYS=30 ./scripts/backup.sh
```

The script uses the SQLite online backup API inside the app container, copies the
result to `backups/`, runs `PRAGMA integrity_check`, and prunes old backups.
Backups contain security telemetry and hashed credentials; encrypt them.
Optional daily schedule:

```cron
30 4 * * * cd /opt/threat-monitor && BACKUP_RETENTION_DAYS=30 ./scripts/backup.sh >>/var/log/xlab-backup.log 2>&1
```

Back up separately:

- `.env` or your Docker secret source.
- `./geoip` or re-download databases.
- External Caddy configuration, certificates and mTLS trust pool.

## Restore

```bash
./scripts/restore.sh backups/threat-monitor-YYYYMMDDTHHMMSSZ.db
```

The script validates the backup before stopping the app, saves a pre-restore
copy, removes stale WAL/SHM files, restores the database and starts the app.
Verify `/ready` and a dashboard read afterwards.

## Upgrade

```bash
git pull --ff-only
docker compose build
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:8000/ready
```

Migrations are forward-only and run automatically. Take a backup before major
upgrades. The `xlab-db` volume persists across upgrades.

## GeoIP updates

```bash
export MAXMIND_LICENSE_KEY='...'
./scripts/update-geoip.sh ./geoip
```

The script validates archives, replaces `.mmdb` files atomically and writes
`.last-update`. The running app reloads changed files automatically
(`GEOIP_RELOAD_SECONDS`, default 300). No restart is normally required.

Optional cron:

```cron
15 3 * * * cd /opt/threat-monitor && MAXMIND_LICENSE_KEY="$(cat /etc/xlab/maxmind.key)" ./scripts/update-geoip.sh ./geoip >>/var/log/xlab-geoip.log 2>&1
```

## Log rotation and persistence

SQLite WAL is checkpointed during maintenance. Docker logs rotate at 10 MB × 3.
Caddy/system logs rotate on the host; the agent handles inode changes, truncation,
partial lines and journald cursor expiration. State is persisted atomically with
mode 0600.

## Resource usage

Target central resources: 2 vCPU, 2 GB RAM, 16 GB storage. Target agent: 1 vCPU,
1 GB RAM.

Measure:

```bash
docker stats --no-stream
systemctl status xlab-agent
sudo -u xlab-agent env PYTHONPATH=/opt/xlab-agent \
  /opt/xlab-agent/venv/bin/python -m xlab_agent status \
  --config /etc/xlab-agent/config.yaml
```

Measured during local verification:

- Single app container idle: ~35–90 MB RSS, low single-digit CPU.
- Agent idle: ~30 MB RSS at a 1 s test polling interval; default 2 s is lower.
- 20,000-event bounded queue/quarantine tested locally; no unbounded growth.
- Sustained throughput numbers depend on log volume and host; use `docker stats`
  and agent delivery-failure/queue-depth health fields for real measurements.

These are observations, not guarantees.

## Troubleshooting

| Problem | Checks |
| --- | --- |
| App fails at startup | Missing/weak secret, broad `TRUSTED_PROXY_ADDRESSES`, malformed `AGENT_ALLOWED_ADDRESSES`, DB permissions. |
| 403 dashboard | Actual peer not in trusted `/32` list, wrong/missing Caddy proxy secret. |
| 401 dashboard | Caddy did not supply a non-empty client-subject identity header. |
| WebSocket rejected | Origin/Host mismatch; Caddy identity/secret not injected. |
| Agent 403 | Source is not in `AGENT_ALLOWED_ADDRESSES`; do not proxy agents via Caddy. |
| Agent 401 | Token expired/used or credential revoked. |
| No collector events | Missing file/ACL, inactive journald unit, missing permissions; inspect agent health on the VPS card. |
| Queue grows | Missing/incorrect central URL, TLS validation failure, revoked credential. |
| GeoIP unknown | Missing `.mmdb`, corrupt file or private/reserved IP. |
| Database growth | Lower retention; inspect `/api/system/status`; vacuum is optional and slow. |

## Security operations

- Rotate `DASHBOARD_PROXY_SECRET` in Caddy and app together.
- Rotate agent credentials from the VPS card (key icon); re-enroll the agent.
- Revoke suspected agent credentials (shield-off icon); events remain.
- Keep the dashboard listener private and firewall it to Caddy only.
- Keep the agent listener private and firewall it to monitored VPS/WireGuard peers.
- Never route `/api/agent/*` through public Caddy.
- Review Caddy mTLS trust and header-overwrite rules whenever Caddy changes.
