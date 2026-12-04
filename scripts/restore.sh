#!/usr/bin/env bash
# Restore a validated SQLite backup created by scripts/backup.sh.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 backups/threat-monitor-YYYYMMDDTHHMMSSZ.db" >&2
  exit 1
fi
BACKUP="$1"
[[ -f "$BACKUP" ]] || { echo "Backup not found: $BACKUP" >&2; exit 1; }

read -r -p "This replaces the live database. Continue? [y/N] " answer
[[ "$answer" =~ ^[Yy]$ ]] || { echo "Aborted."; exit 1; }

# Validate the backup on the host before touching the read-only container.
python3 - "$BACKUP" <<'PY'
import sqlite3
import sys
connection = sqlite3.connect(sys.argv[1])
result = connection.execute("PRAGMA integrity_check").fetchone()[0]
connection.close()
if result != "ok":
    raise SystemExit(f"restore integrity check failed: {result}")
print("restore integrity check: ok")
PY

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p backups
docker compose stop app
docker compose cp app:/data/db/threat-monitor.db "backups/pre-restore-${STAMP}.db" 2>/dev/null || true
docker compose run --rm --no-deps --entrypoint sh app -c \
  'rm -f /data/db/threat-monitor.db-wal /data/db/threat-monitor.db-shm /data/db/threat-monitor.db'
docker compose cp "$BACKUP" app:/data/db/threat-monitor.db
docker compose up -d app
echo "Restore complete. Check: docker compose ps && curl -fsS http://127.0.0.1:${APP_PORT:-8000}/ready"
