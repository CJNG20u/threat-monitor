# Architecture

## Single-container runtime

The production image is a multi-stage build:

1. **Node build stage** — `npm ci` with the committed lockfile builds the React
   PWA with Vite.
2. **Python runtime stage** — FastAPI/Uvicorn serves the compiled PWA, static
   assets, PWA manifest/service worker/icons, REST API, WebSocket endpoint and
   health endpoints from one non-root process.

There is no Nginx and no Caddy inside the application container. An external
Caddy or other authenticated proxy is optional; standalone local administrator
authentication is built in.

## Components

- **FastAPI application** — authentication, validation, normalization, GeoIP,
  SQLite access, analytics, WebSocket fan-out, retention, readiness and static
  file serving.
- **SQLite** — WAL mode on the `xlab-db` volume. A serialized writer and
  short-lived readers; migrations run at startup.
- **Agent** — Python systemd service on each VPS. Tails files/journald, parses,
  redacts, deduplicates, quarantines bad records and persists a bounded queue.
- **Optional reverse proxy** — operator-provided TLS/mTLS/geo/identity proxy. It
  is not part of the production Compose stack and is not required for local auth.
- **GeoIP** — local MaxMind GeoLite2 Country/City/ASN files; reloaded when files
  change.

## Traffic paths

```text
Browser (local session or optional authenticated proxy)
  → dashboard listener :8000 → dashboard APIs + PWA + WebSocket
Agent → agent listener :8001 → agent APIs only
                              ↓
                       validation → bounded queue → SQLite WAL → analytics
```

`python -m app` starts both listeners in one process sharing one lifespan,
database and writer. `ListenerBoundary` enforces route isolation: the dashboard
listener returns 404 for `/api/agent/*`; the agent listener serves only
`/api/agent/*` and health/version endpoints. Both host bindings default to
loopback.

## Authorization boundaries

| Caller | Credential | Allowed |
| --- | --- | --- |
| Local administrator | Scrypt password + opaque HttpOnly session + CSRF header | Dashboard reads/writes, WebSocket |
| Trusted proxy browser | Verified proxy identity + proxy secret from an exact peer | Dashboard reads/writes, WebSocket |
| API automation | `DASHBOARD_API_TOKEN` | Dashboard APIs |
| VPS agent | Per-server bearer credential | Enrollment, events, heartbeat |
| Agent credential | Same agent bearer | **No** dashboard/admin/WebSocket access |

The trusted-proxy decision uses the actual TCP peer (`request.client.host`), the
proxy secret and the identity header. Forwarded client IP headers are never
authoritative. Agent ingestion is separately restricted to
`AGENT_ALLOWED_ADDRESSES` and the isolated agent listener.

## Storage model

- `servers` — configured identity/location, heartbeat resources, service status,
  agent health/collector status.
- `agent_credentials` — one-time enrollment and agent credential hashes,
  revocation/expiry/last-use.
- `events` — normalized events with indexed time, server, source, IP,
  classification, country, port and domain columns.
- `dashboard_users` — local administrators with salted scrypt password hashes.
- `dashboard_sessions` — hashed opaque session tokens, CSRF tokens, expiry and
  revocation state.
- `settings` — non-sensitive UI preferences, retention override, cleanup state.
- `schema_migrations` — applied migrations.

Agent event IDs are content-derived and server-scoped before storage. Agent-side
semantic IDs and local queue uniqueness prevent replay duplicates. Valid events
survive malformed siblings because ingestion validates each event independently.

## Time and ranges

All timestamps are UTC epoch milliseconds in SQLite and ISO-8601 UTC in APIs.
Presets (`1h`, `24h`, `7d`, `30d`) and custom ranges use `[start, end)`. The
previous equal-length window is used only for real comparison values. Empty
previous windows produce `0`, never fabricated percentages.

## Performance boundaries

- WAL, `synchronous=NORMAL`, bounded writer queue, batched inserts.
- SQL aggregates and bounded `LIMIT` queries; IP history capped.
- WebSocket per-client bounded queues, global max clients, slow-client drops.
- Frontend live buffer capped; map arcs capped and sampled.
- File collectors read bounded chunks; journald reads bounded message counts.
- Retention runs in batches only when the writer queue is quiet. Optional
  `VACUUM` is rare and low-ingestion only.
