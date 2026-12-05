# External Caddy integration

The application container does **not** run Caddy or Nginx. It exposes two private
listeners mapped to the same FastAPI process:

- Dashboard: `BIND_ADDRESS:APP_PORT` (default `127.0.0.1:8000`).
- Agents: `AGENT_BIND_ADDRESS:AGENT_PORT` (default `127.0.0.1:8001`).

Your existing Caddy terminates public TLS/mTLS, applies geographic policy and
reaches the dashboard through private WireGuard. Do not proxy `/api/agent/*`
publicly.

## Trust boundary

The app accepts dashboard identity only when all are true:

1. The actual TCP peer is exactly in `TRUSTED_PROXY_ADDRESSES` (`/32`/`/128`).
2. `X-Xlab-Proxy-Secret` equals `DASHBOARD_PROXY_SECRET` in constant time.
3. Caddy injects a single non-empty `X-Xlab-User` from the verified client cert.
4. The request arrives on the private dashboard listener.

`X-Forwarded-For`, `Forwarded` and `X-Real-IP` never decide trust. Caddy must
overwrite client-supplied authentication headers.

## Privacy-safe example with verify_if_given, CRL and PWA exceptions

Use the client-authentication mode already required by your existing policy.
The example below uses `verify_if_given` because your PWA GET/HEAD exceptions
need to remain usable without a certificate. If your current policy is
`require_and_verify`, keep it and preserve your existing exceptions. Do not
weaken mTLS, CRL/revocation, trust pools or geographic restrictions.

```caddyfile
monitor.example.com {
    tls {
        client_auth {
            mode verify_if_given
            trust_pool file /etc/caddy/certs/xlab-ca.pem
            # Keep your existing CRL/revocation configuration here.
        }
    }

    # Boolean marker only. The subject is used only by the matcher and is
    # never written to the access log.
    vars xlab_mtls_authenticated "false"
    @client_cert expression {http.request.tls.client.subject} != ""
    vars @client_cert xlab_mtls_authenticated "true"
    log_append xlab_mtls_authenticated {http.vars.xlab_mtls_authenticated}

    # Optional missing-client-certificate signal. @unauthenticated_non_pwa is
    # your existing/operator-defined matcher. It must only match non-PWA
    # requests that reach certificate authentication and must not match
    # geographically denied requests. The leading "<" records the field before
    # abort executes; ordering is significant.
    log_append @unauthenticated_non_pwa <xlab_mtls_missing true
    abort @unauthenticated_non_pwa

    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        -Server
    }

    log {
        output file /var/log/caddy/access.json {
            roll_size 50MiB
            roll_keep 10
        }
        format filter {
            wrap json
            fields {
                # No request or response headers are retained.
                request>headers delete
                resp_headers delete
                request>tls>client_certificate_fingerprint delete
                request>tls>client_certificate_subject delete
                request>tls>client_certificate_serial delete
                request>tls>client_certificate_issuer delete
                request>tls>client_certificate_not_before delete
                request>tls>client_certificate_not_after delete
                # Remove every query parameter from the logged request URI.
                request>uri regexp "\?.*$" ""
            }
        }
    }

    @agent path /api/agent/*
    handle @agent {
        respond 404
    }

    # Preserve your existing public PWA GET/HEAD exceptions.
    @pwa {
        method GET HEAD
        path /manifest.webmanifest /sw.js /registerSW.js /icon.svg /pwa-192x192.png /pwa-512x512.png /pwa-maskable-512x512.png /assets/*
    }
    handle @pwa {
        reverse_proxy <APP_WIREGUARD_IP>:8000 {
            header_up X-Xlab-User {http.request.tls.client.subject}
            header_up X-Xlab-Proxy-Secret {$XLAB_PROXY_SECRET}
            header_up X-Forwarded-Proto {scheme}
        }
    }

    handle {
        reverse_proxy <APP_WIREGUARD_IP>:8000 {
            header_up X-Xlab-User {http.request.tls.client.subject}
            header_up X-Xlab-Proxy-Secret {$XLAB_PROXY_SECRET}
            header_up X-Forwarded-Proto {scheme}
        }
    }
}
```

- The `filter` encoder removes authorization/cookie values, certificate
  fingerprint/subject/serial/issuer/validity fields, and the entire query string
  from Caddy's access log. Caddy's default `log_credentials` protection must not
  be disabled.
- The top-level `xlab_mtls_authenticated` field emitted by `log_append` is the
  only mTLS success signal the agent reads. It is a boolean/string
  `"true"`/`"false"` marker; no subject, fingerprint, serial or response header
  is used.
- The top-level `xlab_mtls_missing` field is the only missing-client-certificate
  signal. The agent accepts boolean `true` or string `"true"` **and requires
  `status=0`** before classifying `mTLS missing client certificate`. A status 0
  alone, 403, 495/496, generic TLS error or absent `xlab_mtls_authenticated`
  marker is never treated as a missing certificate.
- Do not apply `xlab_mtls_missing` to permitted PWA requests or geographic
  denials. Those policies must keep their existing responses and must not be
  counted as missing-certificate blocks.
- Marker ordering matters. Use the early `log_append ... <key value` form shown
  above so the field is written before `abort`. A late field append or an abort
  evaluated before the append may produce `status=0` without the marker; such a
  record remains an ordinary aborted request and is not counted.
- If your Caddy version does not support a filter field, remove that field filter
  and rely on the agent's allowlist/sanitization; do not re-enable logging of
  certificate subjects or secrets.
- Keep your existing CRL/revocation, trust-pool and geographic configuration.
  Caddy stock builds may not emit explicit revocation evidence; the platform
  reports unknown rather than inventing a certificate failure.
- WebSocket upgrades require no extra Caddy directive.
- Set `TRUSTED_PROXY_ADDRESSES` to Caddy's exact observed peer. If Caddy is
  remote over WireGuard, that is its WireGuard address. If same-host Caddy uses a
  Docker-published loopback port, find the bridge source in
  `docker compose logs app` and list that exact `/32`.
- Bind the dashboard to WireGuard or loopback, never `0.0.0.0`.

## Agent mTLS capability flags

After enabling the Caddy marker and runtime logging, explicitly opt in on each
agent:

```yaml
collectors:
  caddy_access_files:
    - "/var/log/caddy/access.json"
  journald:
    enabled: true
    caddy_units:
      - "caddy.service"
  caddy_mtls_success_monitoring: true
  caddy_mtls_missing_monitoring: true
  caddy_mtls_rejection_monitoring: false
```

Success, missing-certificate and rejection monitoring are separate.
`caddy_mtls_missing_monitoring` uses only the Caddy access log and therefore does
not require Caddy runtime logging. Availability requires an active
collector **and** the explicit flag; thousands of ordinary Caddy requests do not
make mTLS telemetry available. Availability also requires a fresh agent
heartbeat. If the relevant flag is false, the dashboard reports `No telemetry`
rather than zero events.

## Minimum logging changes for mTLS telemetry

1. Add/verify the JSON access log block above, including the success marker,
   optional missing-certificate marker and privacy filter.
2. Missing-certificate monitoring does not need runtime logs. Only enable
   Caddy runtime logging if you explicitly want the other runtime-derived
   categories.
3. Grant read access:

```bash
sudo usermod -aG caddy xlab-agent
sudo usermod -aG systemd-journal xlab-agent
sudo setfacl -m u:xlab-agent:r /var/log/caddy/access.json
sudo systemctl restart xlab-agent
```

No debug/verbose logging is required. Runtime messages are parsed through the
agent allowlist; raw journal messages, certificate materials, JWTs, query values,
cookies and authorization headers are never stored or transmitted.

## Determining the trusted peer address

```bash
docker compose logs app | grep '/api/'
```

Use the exact source FastAPI sees, not the public client address. Never trust a
broad Docker/WireGuard subnet.

## Firewall restrictions

Apply manually after review (examples only):

```bash
# Dashboard: only Caddy
nft add rule inet filter input ip saddr <CADDY_WG_IP> tcp dport 8000 accept
nft add rule inet filter input tcp dport 8000 drop

# Agent listener: only monitored private peers
nft add rule inet filter input ip saddr <MONITORING_WG_CIDR> tcp dport 8001 accept
nft add rule inet filter input tcp dport 8001 drop
```

Public internet should reach only Caddy's HTTPS port. Never publish the backend,
database or agent listener publicly.

## Boundary test

`tests/integration/caddy_trust_test.sh` starts a temporary Caddy container and
verifies header overwrite and direct-access rejection. It is not part of the
production stack.
