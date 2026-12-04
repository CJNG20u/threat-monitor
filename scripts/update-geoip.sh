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
  tar -xzf "${TMP}/${edition}.tar.gz" -C "$TMP"
done

find "$TMP" -name '*.mmdb' -exec cp -f {} "$DEST"/ \;
chmod 0644 "$DEST"/*.mmdb
echo "GeoLite2 databases installed in ${DEST}. Restart the backend to load them:"
echo "  docker compose restart backend"
