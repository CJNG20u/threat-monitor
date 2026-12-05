# External Caddy integration

The production application container does **not** run Caddy or Nginx. It exposes
two private listeners mapped to the same FastAPI process:

- Dashboard listener: `BIND_ADDRESS:APP_PORT` (default `127.0.0.1:8000`).
- Agent listener: `AGENT_BIND_ADDRESS:AGENT_PORT` (default `127.0.0.1:8001`).

Your existing external Caddy remains responsible for public HTTPS, TLS/mTLS,
geographic policy, HSTS and network access.

## Trust boundary

Caddy is trusted only when all of the following hold:

1. The TCP peer observed by FastAPI is exactly listed in
   `TRUSTED_PROXY_ADDRESSES` (`/32` or `/128`).
2. Caddy injects `X-Xlab-Proxy-Secret` equal to `DASHBOARD_PROXY_SECRET`.
3. Caddy injects `X-Xlab-User` from the verified client certificate subject.
4. The request arrived on the private dashboard listener.

The app ignores `X-Forwarded-For`, `Forwarded` and `X-Real-IP` for this decision.
Caddy must overwrite client-supplied authentication headers.

## Example Caddyfile

```caddyfile
monitor.example.com {
    tls {
        client_auth {
            mode require_and_verify
            trust_pool file /etc/caddy/certs/xlab-ca.pem
        }
    }

    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        -Server
    }

    @agent path /api/agent/*
    handle @agent {
        respond 404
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

- `XLAB_PROXY_SECRET` must be set in Caddy's environment/service. Do not put the
  literal secret in the Caddyfile.
- Do not proxy `/api/agent/*` publicly. Agents connect directly to the separate
  private agent listener.
- WebSocket upgrades work through Caddy automatically.

## Determining the trusted peer address

Use the exact source address FastAPI sees, not the public client address:

```bash
docker compose logs app | grep '/api/'
```

For a remote Caddy over WireGuard, use Caddy's WireGuard address. For same-host
Caddy connecting to a Docker-published loopback port, the app typically sees the
Docker bridge gateway; list that exact `/32`. Do not use a broad Docker subnet or
`0.0.0.0/0`.

## Firewall restrictions

Apply manually after review (examples only):

```bash
# Caddy dashboard
nft add rule inet filter input ip saddr <CADDY_WG_IP> tcp dport 8000 accept
nft add rule inet filter input tcp dport 8000 drop

# Agents only
nft add rule inet filter input ip saddr <MONITORING_WG_CIDR> tcp dport 8001 accept
nft add rule inet filter input tcp dport 8001 drop
```

Public internet should reach only Caddy's HTTPS port. The app database/API/agent
ports must never be public.

## Testing the boundary

`tests/integration/caddy_trust_test.sh` starts a temporary Caddy container with a
fixed test network. It verifies that:

- Caddy overwrites spoofed identity/secret headers with verified values.
- A direct request from an untrusted peer is rejected even if it knows the secret.

It is test-only and is not included in the production Compose stack.

## Minimum logging changes for mTLS telemetry

Do not change Caddy's mTLS, CRL or geographic policy. Only add/verify logging:

1. Enable JSON access logging for the protected site:

```caddyfile
log {
    output file /var/log/caddy/access.json {
        roll_size 50MiB
        roll_keep 10
    }
    format json
}
```

2. Keep Caddy runtime logs available to journald (normally `caddy.service`).
   The agent's default `journald.caddy_units` is `["caddy.service"]`.

3. If runtime logs are written to a file instead, add the path to
   `collectors.caddy_runtime_files` in `/etc/xlab-agent/config.yaml`.

4. Ensure the agent can read both sources:

```bash
sudo usermod -aG caddy xlab-agent
sudo usermod -aG systemd-journal xlab-agent
sudo setfacl -m u:xlab-agent:r /var/log/caddy/access.json
sudo systemctl restart xlab-agent
```

The agent uses access logs for successful client certificate evidence and
runtime logs for explicit missing/invalid/expired/revoked/hostname/TLS failure
categories. HTTP 403 alone is never treated as a geographic block; Caddy must
emit explicit geographic policy evidence. Certificate subjects, serial numbers,
fingerprints and raw journal messages are never stored or transmitted. Caddy
stock versions may not emit explicit CRL/revocation evidence; when they do not,
the event remains unknown rather than fabricated.
