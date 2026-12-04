#!/usr/bin/env bash
# Temporary, test-only Caddy trust-boundary regression test.
# Production does NOT include Caddy in the application Compose stack.
set -euo pipefail

IMAGE="${XLAB_IMAGE:-threat-monitor-app:latest}"
SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
NETWORK="xlab-caddy-test"
APP="xlab-caddy-test-app"
CADDY="xlab-caddy-test-caddy"
TMP="$(mktemp -d)"
trap 'docker rm -f "$CADDY" "$APP" >/dev/null 2>&1 || true; docker network rm "$NETWORK" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

cat > "$TMP/Caddyfile" <<EOF
{
    admin off
}
:8080 {
    header {
        -Server
    }
    reverse_proxy 172.30.0.2:8000 {
        # Caddy overwrites both values supplied by an untrusted client.
        header_up X-Xlab-User "caddy-verified-operator"
        header_up X-Xlab-Proxy-Secret "${SECRET}"
    }
}
EOF

docker network rm "$NETWORK" >/dev/null 2>&1 || true
docker network create --subnet 172.30.0.0/24 "$NETWORK" >/dev/null
docker run -d --name "$APP" --network "$NETWORK" --ip 172.30.0.2 \
  --read-only --tmpfs /tmp \
  -e ENVIRONMENT=production \
  -e DASHBOARD_AUTH_MODE=trusted_proxy \
  -e DASHBOARD_PROXY_SECRET="$SECRET" \
  -e TRUSTED_PROXY_ADDRESSES=172.30.0.3/32 \
  -e AGENT_ALLOWED_ADDRESSES=172.30.0.4/32 \
  -e DATA_DIR=/tmp \
  -e DATABASE_PATH=/tmp/test.db \
  -e GEOIP_ENABLED=false \
  "$IMAGE" >/dev/null

for _ in $(seq 1 30); do
  if docker run --rm --network "$NETWORK" curlimages/curl:8.11.1 -fsS http://172.30.0.2:8000/ready >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

docker run -d --name "$CADDY" --network "$NETWORK" --ip 172.30.0.3 \
  -p 127.0.0.1:18082:8080 \
  -v "$TMP/Caddyfile:/etc/caddy/Caddyfile:ro" \
  caddy:2.8-alpine >/dev/null

for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:18082/ready >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

through=$(curl -sS -o /dev/null -w '%{http_code}' \
  -H 'X-Xlab-User: attacker-supplied' \
  -H 'X-Xlab-Proxy-Secret: attacker-supplied' \
  http://127.0.0.1:18082/api/servers)
direct=$(docker run --rm --network "$NETWORK" --ip 172.30.0.4 curlimages/curl:8.11.1 \
  -sS -o /dev/null -w '%{http_code}' \
  -H 'X-Xlab-User: attacker-supplied' \
  -H "X-Xlab-Proxy-Secret: ${SECRET}" \
  http://172.30.0.2:8000/api/servers)

echo "through_caddy=${through} direct_spoof=${direct}"
[[ "$through" == "200" ]]
[[ "$direct" == "403" ]]
echo "Caddy trust-boundary integration test passed"
