#!/usr/bin/env bash
# Consistent SQLite backup using the online backup API inside the backend.
set -euo pipefail

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p backups
docker compose exec -T backend python - <<'PY'
import sqlite3
source = sqlite3.connect('/data/db/threat-monitor.db')
target = sqlite3.connect('/data/db/threat-monitor-backup.db')
source.backup(target)
target.close()
source.close()
print('sqlite backup complete')
PY
docker compose cp backend:/data/db/threat-monitor-backup.db "backups/threat-monitor-${STAMP}.db"
docker compose exec -T backend rm -f /data/db/threat-monitor-backup.db
echo "Backup written to backups/threat-monitor-${STAMP}.db"
echo "The database contains security telemetry. Store backups encrypted."
