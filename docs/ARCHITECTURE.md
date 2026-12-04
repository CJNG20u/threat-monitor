# Architecture

## Single-container runtime

The production image is a multi-stage build:

1. **Node build stage** — `npm ci` with the committed lockfile builds the React
   PWA with Vite.
2. **Python runtime stage** — FastAPI/Uvicorn serves the compiled PWA, static
   assets, PWA manifest/service worker/icons, REST API, WebSocket endpoint and
   health endpoints from one non-root process.

There is no Nginx and no Caddy inside the application container. The existing
external Caddy terminates public TLS/mTLS, applies geographic policy and reaches
the dashboard listener through private WireGuard.

## Components

- **FastAPI application** — authentication, validation, normalization, GeoIP,
  SQLite access, analytics, WebSocket fan-out, retention, readiness and static
  file serving.
- **SQLite** — WAL mode on the `xlab-db` volume. A serialized writer and
  short-lived readers; migrations run at startup.
- **Agent** — Python systemd service on each VPS. Tails files/journald, parses,
  redacts, deduplicates, quarantines bad records and persists a bounded queue.
- **Existing Caddy** — operator-provided external mTLS/geo reverse proxy. It is
  not part of the production Compose stack.
- **GeoIP** — local MaxMind GeoLite2 Country/City/ASN files; reloaded when files
  change.

## Traffic paths

```text
Browser (mTLS) → external Caddy → dashboard listener (private) → FastAPI
Agent → private/authenticated listener → FastAPI → validation → queue
                                                      ↓
                                               SQLite WAL → analytics / WebSocket
```

The dashboard listener and agent listener are separate published ports mapped to
the same container port. Network policy restricts each to its intended peer set.

## Authorization boundaries

| Caller | Credential | Allowed |
| --- | --- | --- |
| Operator/browser | Caddy mTLS + injected identity + proxy secret from an exact peer | Dashboard reads/writes, WebSocket |
| API automation | `DASHBOARD_API_TOKEN` only in token mode | Dashboard APIs |
| VPS agent | Per-server bearer credential | Enrollment, events, heartbeat |
| Agent credential | Same agent bearer | **No** dashboard/admin/WebSocket access |

The dashboard trust decision uses the actual TCP peer (`request.client.host`),
the proxy secret and the identity header. Forwarded client IP headers are never
authoritative for this decision. Agent ingestion is separately restricted to
`AGENT_ALLOWED_ADDRESSES`.

## Storage model

- `servers` — configured identity/location, heartbeat resources, service status,
  agent health/collector status.
- `agent_credentials` — one-time enrollment and agent credential hashes,
  revocation/expiry/last-use.
- `events` — normalized events with indexed time, server, source, IP,
  classification, country, port and domain columns.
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
