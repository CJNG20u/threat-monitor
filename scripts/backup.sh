#!/usr/bin/env bash
# Consistent SQLite backup using the online backup API inside the app container.
set -euo pipefail

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
KEEP_DAYS="${BACKUP_RETENTION_DAYS:-30}"
mkdir -p backups

docker compose exec -T app python - <<'PY'
import sqlite3
source = sqlite3.connect('/data/db/threat-monitor.db')
target = sqlite3.connect('/data/db/threat-monitor-backup.db')
source.backup(target)
target.close()
source.close()
print('sqlite backup complete')
PY
docker compose cp app:/data/db/threat-monitor-backup.db "backups/threat-monitor-${STAMP}.db"
docker compose exec -T app rm -f /data/db/threat-monitor-backup.db
python3 - <<PY
import sqlite3
path = "backups/threat-monitor-${STAMP}.db"
connection = sqlite3.connect(path)
result = connection.execute("PRAGMA integrity_check").fetchone()[0]
connection.close()
if result != "ok":
    raise SystemExit(f"backup integrity check failed: {result}")
print("backup integrity check: ok")
PY
find backups -maxdepth 1 -type f -name 'threat-monitor-*.db' -mtime "+${KEEP_DAYS}" -delete
echo "Backup written and validated: backups/threat-monitor-${STAMP}.db"
echo "The database contains security telemetry. Store backups encrypted."
echo "Back up .env, ./geoip and the Caddy configuration separately."
