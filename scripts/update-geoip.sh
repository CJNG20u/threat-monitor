#!/usr/bin/env bash
# Download local MaxMind GeoLite2 databases from a user-provided account.
# The license key stays in the shell environment and is never sent to the app.
set -euo pipefail

: "${MAXMIND_LICENSE_KEY:?Set MAXMIND_LICENSE_KEY in your shell (never commit it)}"
DEST="${1:-./geoip}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$DEST"
for edition in GeoLite2-Country GeoLite2-City GeoLite2-ASN; do
  echo "Downloading ${edition}..."
  curl -fsSL --retry 3 \
    --get "https://download.maxmind.com/app/geoip_download" \
    --data-urlencode "edition_id=${edition}" \
    --data-urlencode "license_key=${MAXMIND_LICENSE_KEY}" \
    --data-urlencode "suffix=tar.gz" \
    -o "${TMP}/${edition}.tar.gz"
  if ! tar -tzf "${TMP}/${edition}.tar.gz" | grep -q '\.mmdb$'; then
    echo "Download validation failed for ${edition}: no .mmdb in archive" >&2
    exit 1
  fi
  mkdir -p "${TMP}/${edition}"
  tar -xzf "${TMP}/${edition}.tar.gz" -C "${TMP}/${edition}"
done

# Atomically replace each database only after every download validated.
for edition in GeoLite2-Country GeoLite2-City GeoLite2-ASN; do
  source_file="$(find "${TMP}/${edition}" -name "${edition}.mmdb" -print -quit)"
  if [[ -z "$source_file" || ! -s "$source_file" ]]; then
    echo "Validated database is missing or empty: ${edition}" >&2
    exit 1
  fi
  install -m 0644 "$source_file" "$DEST/.${edition}.mmdb.tmp"
  mv -f "$DEST/.${edition}.mmdb.tmp" "$DEST/${edition}.mmdb"
done

date -u +%Y-%m-%dT%H:%M:%SZ > "$DEST/.last-update"
chmod 0644 "$DEST"/*.mmdb "$DEST/.last-update"
echo "GeoLite2 databases atomically installed in ${DEST}."
echo "The backend reloads changed databases automatically (GEOIP_RELOAD_SECONDS)."
echo "If needed: docker compose restart app"
