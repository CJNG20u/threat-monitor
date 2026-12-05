# Upgrading

## Before every upgrade

1. Read `CHANGELOG.md` and the release notes.
2. Back up the database: `./scripts/backup.sh`.
3. Back up `.env`, `./geoip` and any external reverse-proxy configuration.
4. Confirm `/ready` is healthy and no maintenance is running.
5. Keep the previous image tag so you can roll back.

## Docker Compose application upgrade

```bash
cd /opt/threat-monitor
./scripts/backup.sh
git fetch --tags
git checkout vX.Y.Z          # or pull the reviewed main commit
docker compose build --pull
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:8000/ready
```

Database migrations are additive and run automatically at startup. Do not edit
or reorder an applied migration file: the runner tracks versions, but SQLite does
not re-run old versions. New columns must be nullable or carry defaults so old
data remains readable.

For image-based installations, replace the build step with the released GHCR
image tag and `docker compose pull`.

## Local authentication compatibility

If upgrading an existing trusted-proxy deployment, keep
`DASHBOARD_AUTH_MODE=trusted_proxy` and the existing proxy secret/identity
headers. Do not switch to `local` unless you intend to create a local
administrator.

New installations default to `local`. After first start, read
`/data/db/setup-token` or set `DASHBOARD_SETUP_TOKEN`, then create the administrator.

If a local administrator password is lost after an upgrade, reset it with
`docker compose exec -e XLAB_ADMIN_PASSWORD='...' app python -m app reset-password
--username admin`.

The new dashboard/agent listener separation uses container ports `8000`
(dashboard) and `8001` (agents). Existing host mappings must point the dashboard
host port at `8000` and the agent host port at `8001`.

## Agent upgrade

```bash
cd /path/to/threat-monitor
git fetch --tags
git checkout vX.Y.Z
sudo ./agent/install.sh --server https://<private-agent-endpoint>
sudo systemctl restart xlab-agent
```

The installer preserves `/etc/xlab-agent/config.yaml`, the credential file,
collector offsets and the bounded queue. Review new collector flags in
`agent/config.example.yaml` and opt in deliberately. The package is now installed
at `/opt/xlab-agent/xlab-agent` style layout with `PYTHONPATH=/opt/xlab-agent`.
Do not remove the service account or queue during a normal upgrade.

## Rollback

```bash
docker compose down
git checkout <previous-tag>
docker compose build --pull
docker compose up -d
```

If a migration is incompatible with the previous version, restore the pre-upgrade
backup with `./scripts/restore.sh backups/<file>.db` before starting the old
image. Restoring is destructive to newer data; confirm before proceeding.

## Post-upgrade checks

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/ready
docker compose logs --tail=100 app
```

Sign in, verify fleet status, live events and Caddy/SSH/firewall pages, then
confirm the agent heartbeat and queue depth have recovered.
