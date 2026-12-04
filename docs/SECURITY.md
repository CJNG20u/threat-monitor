# Security model

## Threat model

The platform assumes:

- The host, Docker daemon and Caddy configuration are trusted.
- The existing Caddy mTLS policy authenticates dashboard operators.
- Remote VPS hosts are less trusted than the central server; an agent may be
  compromised or offline.
- Log contents are untrusted input. They may contain control characters,
  spoofed headers, secrets or misleading strings.

## Dashboard authentication

`DASHBOARD_AUTH_MODE` supports:

- `trusted_proxy` (default, recommended): the request peer must be inside
  `TRUSTED_PROXY_CIDRS`; `DASHBOARD_PROXY_SECRET` must match; and the configured
  identity header must be non-empty. The frontend Nginx adds the secret and
  forwards only `X-Xlab-User` from Caddy. Caddy overwrites that header from the
  verified client certificate subject.
- `token`: `Authorization: Bearer $DASHBOARD_API_TOKEN` with constant-time
  comparison. Intended for API automation.
- `disabled`: only allowed outside production; refused at startup in production.

The frontend port should bind to loopback or a WireGuard address. If an attacker
can reach the frontend port directly, they can supply an identity header because
the port is the trust boundary. Keep it loopback/WireGuard-bound and firewall it.

## Agent authentication and isolation

- Enrollment tokens are one-time, expiring and stored as SHA-256 hashes.
- Agent bearer credentials are random 32-byte values, hashed at rest, scoped to
  one server and cannot access dashboard/admin endpoints.
- Revocation takes effect immediately. Rotation revokes old credentials and
  issues a new enrollment token.
- The backend derives the server ID from the credential; an agent cannot choose
  another server identity.
- Event timestamps are validated against retention and future skew. Batches are
  size-limited and rate-limited. Duplicate IDs are ignored.

## Reverse proxy and CSRF

- Same-origin only by default; CORS is disabled unless `ALLOWED_ORIGINS` is set.
- Mutating dashboard requests must be JSON when a body is present and, when an
  `Origin` header exists, it must match the request host or an allowed origin.
- WebSocket handshakes require a valid Origin matching the public Host (or an
  explicit allowlist) plus dashboard authentication. Agent credentials are not
  accepted.
- Nginx sends `X-Xlab-Proxy-Secret` to the backend, so direct access to the
  backend from another container/host without the secret is rejected.

## Input and output safety

- Pydantic schemas use `extra="forbid"` for ingress, bounded strings and typed
  enums. Validation errors never echo submitted values (which could include
  enrollment tokens).
- Raw logs are redacted server-side and agent-side. Authorization, cookies,
  passwords, tokens, API keys, session identifiers and sensitive query
  parameters are replaced with `[REDACTED]`. Only a bounded summary is stored.
- Frontend renders React text nodes (escaped); log text is additionally
  sanitized for control characters.
- The PWA service worker enforces `NetworkOnly` for `/api/*`, `/ws/*` and
  `/health`. Sensitive responses and security logs are never cached.
- Security headers are set by both Nginx and the backend. API responses use
  `Cache-Control: no-store`.

## Containers

- Backend and frontend run as non-root (UID 10001 and 101).
- Read-only root filesystems; writable tmpfs/volumes only where required.
- `cap_drop: ALL`, `no-new-privileges`.
- Backend port not published. Only the frontend loopback/ WireGuard port is
  published.
- No Docker socket, privileged mode or host filesystem mounts.
- Frontend Nginx config is rendered into tmpfs, so the read-only root works.

## Privacy mode

Privacy mode masks IPs, hostnames, domains, cities/locations and coordinates in
the visible UI, map labels, event details, server cards, tooltips and exports.
It is a screenshot-protection feature. It is **not** an authorization boundary;
users who can access the dashboard can disable it.

## Deliberate non-goals

- No remote command execution, remote shell, arbitrary file read or automatic
  firewall/SSH/Caddy mutation.
- No automatic IP banning.
- No automatic third-party IP reputation lookups or analytics trackers.
- No fabricated incidents, reputation scores, health or historical statistics.
