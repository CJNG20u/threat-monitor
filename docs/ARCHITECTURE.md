# Architecture

## Components

1. **Frontend** — React 19 PWA built by Vite. It preserves the approved visual
   design and talks only to same-origin `/api/*` and `/ws/events`.
2. **Frontend Nginx** — unprivileged Nginx container. Serves static assets and
   reverse-proxies API/WebSocket traffic to the backend over the internal Docker
   network. It runs read-only with a tmpfs render target.
3. **Backend** — FastAPI + Uvicorn, single worker. Authenticates dashboard and
   agent requests, validates/normalizes events, enriches GeoIP, writes SQLite,
   computes analytics and fans out WebSocket batches.
4. **SQLite** — WAL mode on a persistent named volume. One serialized writer and
   short-lived read connections. Migrations are applied at startup.
5. **Agent** — Python service on each VPS. Tails files and journald, parses
   formats, redacts secrets, deduplicates and persists a bounded queue. It makes
   outbound HTTPS requests only.

## Data flow

```text
Caddy/firewall/sshd logs
  → agent collector (file offset / journald cursor)
  → parser (conservative classification)
  → redaction
  → SQLite offline queue (bounded)
  → POST /api/agent/events (bearer credential)
  → schema validation + server-authoritative action mapping
  → GeoIP enrichment
  → bounded writer queue / batched insert (INSERT OR IGNORE)
  → WebSocket hub (bounded per-client queue)
  → dashboard REST + live map
```

## Authorization boundaries

| Caller | Credential | Allowed |
| --- | --- | --- |
| Operator/browser | Caddy mTLS + injected identity header through trusted Nginx | Dashboard reads/writes |
| API automation | `Authorization: Bearer $DASHBOARD_API_TOKEN` (token mode) | Dashboard APIs |
| VPS agent | `Authorization: Bearer xlab_agent_...` | Enroll (one-time token), events, heartbeat |
| Agent credential | Same agent bearer | **No** dashboard/admin routes |

The backend rejects dashboard requests unless the peer is in
`TRUSTED_PROXY_CIDRS`, the shared proxy secret matches and an identity header is
present (trusted-proxy mode), or a valid dashboard bearer token is supplied
(token mode). It cannot be reached from the public internet because compose
does not publish its port.

## Storage model

- `servers` — configured VPS identity, location, health metrics, service status.
- `agent_credentials` — one-time enrollment and agent bearer hashes, revocation,
  expiry, last-use timestamps.
- `events` — normalized events with indexed `ts_ms`, `server_id`, `source`,
  `source_ip`, `classification`, `country_code`, `destination_port`, `domain`.
- `settings` — non-sensitive UI preferences and retention override.
- `schema_migrations` — applied migration versions.

Event IDs are deterministic (server + source + timestamp + IP/ports +
dedupe evidence), so retries are idempotent. Agent-side semantic dedupe keys
prevent duplicate SSH/ Fail2Ban lines from being stored twice.

## Time and ranges

All timestamps are stored as UTC epoch milliseconds. API timestamps are ISO-8601
UTC. Presets (`1h`, `24h`, `7d`, `30d`) and custom start/end dates are converted
to `[start, end)` windows; the previous equal-length window is used only for
actual comparison values. Empty previous windows produce `0`, not fabricated
percentages.

## Performance choices

- `PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, memory temp store, 16 MB cache.
- Bounded ingestion queue and serialized writer; batched `executemany`.
- Analytics use SQL aggregates, `COUNT(DISTINCT ...)`, grouped buckets and
  bounded `LIMIT` queries. IP history is capped at 5,000 rows.
- WebSocket clients have bounded queues and batched sends; slow clients drop
  oldest buffered events.
- Frontend live buffer is capped at 500 events; map arcs are capped.
- Retention deletes in batches and avoids running while the writer queue is
  busy. It also enforces `DATABASE_MAX_MB`.
