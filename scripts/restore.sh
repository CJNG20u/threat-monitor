#!/usr/bin/env bash
# Restore a SQLite backup created by scripts/backup.sh.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 backups/threat-monitor-YYYYMMDDTHHMMSSZ.db" >&2
  exit 1
fi
BACKUP="$1"
[[ -f "$BACKUP" ]] || { echo "Backup not found: $BACKUP" >&2; exit 1; }

read -r -p "This replaces the live database. Continue? [y/N] " answer
[[ "$answer" =~ ^[Yy]$ ]] || { echo "Aborted."; exit 1; }

docker compose stop backend
docker compose run --rm --no-deps --entrypoint sh backend -c \
  'rm -f /data/db/threat-monitor.db-wal /data/db/threat-monitor.db-shm /data/db/threat-monitor.db'
docker compose cp "$BACKUP" backend:/data/db/threat-monitor.db
docker compose up -d backend
echo "Restore complete. Check: docker compose ps && curl -fsS http://127.0.0.1:${APP_PORT:-8080}/health"
