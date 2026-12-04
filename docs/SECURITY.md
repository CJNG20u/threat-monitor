# Security model

## Threat model

Trusted: host, Docker daemon, external Caddy configuration and the operator's
mTLS trust policy.

Untrusted: remote VPS hosts, agents, log contents, client-supplied headers,
request bodies, query strings and WebSocket payloads.

## Dashboard authentication

`trusted_proxy` mode requires all of:

1. The actual TCP peer is listed exactly in `TRUSTED_PROXY_ADDRESSES` (`/32` or
   `/128`). Broad Docker/WireGuard networks are rejected at startup.
2. `X-Xlab-Proxy-Secret` matches `DASHBOARD_PROXY_SECRET` with
   `hmac.compare_digest`.
3. The configured identity header (default `X-Xlab-User`) exists, is a single
   header, is non-empty, contains no control characters, and is ≤256 characters.
4. The request reaches the private dashboard listener.

Direct clients cannot convert their own identity header into authentication:
Caddy must overwrite it from `{http.request.tls.client.subject}`. The app never
derives trust from `X-Forwarded-For`, `Forwarded`, `X-Real-IP` or similar.

`token` mode validates a strong `DASHBOARD_API_TOKEN`; it is intended for API
automation. `disabled` is refused except in test mode.

## Proxy secret requirements

Production startup fails when the secret is missing, a known placeholder, shorter
than 32 characters, or too low-diversity. The Compose file requires the variable;
no predictable default exists. Generate with:

```bash
openssl rand -hex 32
```

Secrets are never logged. `.env` and credential files are ignored by Git.

## Agent boundary

- Agent API is independently restricted to `AGENT_ALLOWED_ADDRESSES`.
- Enrollment tokens are one-time, expiring and stored hashed; consumption is
  atomic under the SQLite writer lock.
- Agent credentials are random 48-byte URL-safe values, stored hashed, tied to
  one server and cannot call dashboard/admin/WebSocket routes.
- Revocation is immediate. Rotation revokes old agent and enrollment credentials.
- Agent-supplied server identity is ignored; server identity comes from the
  credential.
- Timestamps are bounded by retention and future skew; event payloads are
  size-limited; duplicate IDs are ignored.
- Caddy must return 404 for `/api/agent/*`; agents use the private listener.

## Input and output safety

- Pydantic ingress schemas use `extra="forbid"` where appropriate, bounded
  strings/enums and per-event validation. Validation errors never echo submitted
  values.
- Raw logs are redacted on the agent and again on the backend. Authorization,
  cookies, passwords, tokens, session IDs, API keys and sensitive query parameters
  become `[REDACTED]`. Only bounded summaries are stored.
- React escapes rendered text; log text is sanitized for control characters.
- CSV/JSON exports honor privacy mode, including source IPs, locations,
  coordinates, domains and raw summaries.
- Service worker is NetworkOnly for `/api/*`, `/ws/*` and health; sensitive
  responses are never cached.
- Security headers are applied by FastAPI to HTML, static assets, API errors and
  authentication failures. CSP has no `unsafe-eval`; `connect-src` is same-origin.
  HSTS belongs at Caddy.

## Containers

- Single non-root application container (UID 10001).
- Read-only root filesystem; writable tmpfs for `/tmp`; persistent data volume.
- `cap_drop: ALL`, `no-new-privileges`.
- No privileged mode, Docker socket, host filesystem mount, Nginx or internal
  Caddy.
- Only the dashboard and agent listeners are published; both default to loopback
  and must be firewall-restricted to Caddy/agent peers.

## Privacy mode

Privacy mode masks IPs, hostnames, domains, cities, coordinates, map/tooltip
details, event details, server cards and exports. It is a screenshot-protection
feature, not an authorization boundary.

## Deliberate non-goals

- No remote shell/command execution, automatic firewall changes, automatic SSH
  changes or automatic IP banning.
- No third-party IP reputation lookups by default.
- No fabricated incidents, health, percentages or historical statistics.
