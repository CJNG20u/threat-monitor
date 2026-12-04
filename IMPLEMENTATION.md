# xLab Threat Monitor — Production Implementation Plan

Status: **COMPLETE**
Target version: **1.0.0**
Baseline commit: `a312d84` (frontend shell)

## Objective

Turn the approved React PWA into a complete self-hosted monitoring platform:

- FastAPI + SQLite (WAL) backend with authenticated agent ingestion, GeoIP, analytics, WebSockets and retention.
- Lightweight read-only Linux agent (systemd, no Docker) for Caddy, firewall, SSH and optional Fail2Ban telemetry.
- Production Docker Compose stack with an unprivileged Nginx frontend reverse-proxying same-origin `/api` and `/ws`.
- Preserve the existing frontend design, pages, map, charts, animations, palette and PWA behavior.

## Progress Checklist

### Phase 1 — Inspection, dependency cleanup, build fixes
- [x] Repository and frontend contract inspected (`src/types/security.ts`, `src/services/*`, pages)
- [x] `IMPLEMENTATION.md` created and maintained
- [x] Renamed package to `xlab-threat-monitor`, version 1.0.0
- [x] Removed unused dependencies (`@google/genai`, `maplibre-gl`, `express`, `dotenv`, `tsx`, `autoprefixer`, unused types)
- [x] Committed npm lockfile; removed `bun.lock`; Dockerfile uses `npm ci`
- [x] Bundled Google fonts locally (14 woff2 files), removed external font/runtime caching and preconnect links
- [x] Nginx template rendered into tmpfs for read-only root filesystem
- [x] Same-origin `/api` + `/ws` reverse proxy with no SPA fallthrough
- [x] TypeScript compile and production build pass

### Phase 2 — Backend foundation, auth, API contracts
- [x] Config, structured JSON logging, security headers, restricted CORS/CSRF posture
- [x] SQLite WAL database, migrations, indexes, settings
- [x] Pydantic models and API schemas matching the frontend
- [x] Dashboard authentication (trusted proxy identity + shared secret / bearer token), fail-closed
- [x] All required dashboard endpoints with real empty-state responses
- [x] Retention/cleanup + storage limits (configurable days and MB)
- [x] Health endpoint and GeoIP availability status

### Phase 3 — Agent, enrollment, ingestion, heartbeats
- [x] Server CRUD with one-time enrollment tokens
- [x] Agent enroll / events / heartbeat endpoints with hashed credentials
- [x] Credential rotation and revocation (API + dashboard controls)
- [x] Bounded ingestion queue, batch validation, dedupe, rate limits, size limits
- [x] Agent package: config, install/uninstall, systemd, persistent offsets/queue
- [x] Journald cursor tracking, log rotation, reconnect/backoff, graceful shutdown
- [x] CPU/RAM/disk/uptime/service monitoring

### Phase 4 — Parsers and GeoIP
- [x] Caddy JSON access/runtime parser with conservative classification
- [x] Firewall parser (UFW, nftables, iptables, netfilter) IPv4/IPv6
- [x] SSH and optional Fail2Ban parsers
- [x] Redaction of credentials/tokens/cookies/query secrets
- [x] MaxMind GeoLite2 Country/City/ASN enrichment with cache; graceful absence
- [x] Trusted proxy handling for forwarded IPs

### Phase 5 — Real analytics, frontend integration, live map
- [x] Overview, events, countries, ports, traffic, Caddy, firewall, SSH, IP, servers, settings
- [x] Time-range and server filters
- [x] WebSocket auth, origin validation, bounded buffering/batching
- [x] Frontend bounded WS buffer + payload validation
- [x] Map excludes unknown geolocation; real arcs/heatmap
- [x] Demo mode isolated; production disconnected state never substitutes mocks

### Phase 6 — Docker, hardening, docs
- [x] Backend/frontend Dockerfiles, Compose, volumes, healthchecks, non-root/read-only
- [x] `.env.example`, `.dockerignore`
- [x] README + docs (install, agent, Caddy, firewall, SSH, GeoIP, WireGuard, mTLS, backup, upgrade, troubleshooting)
- [x] Metric definitions and limitations documented

### Phase 7 — Tests and verification
- [x] Backend pytest suite (contracts, auth, enrollment, isolation/revocation, ingestion, dedupe, multi-server IDs, IPv6, GeoIP, analytics, ranges, retention, WS, invalid payloads, redaction, outage)
- [x] Agent pytest suite (Caddy/firewall/SSH/Fail2Ban parsing, IPv6, redaction, queue, offsets, rotation, partial lines)
- [x] Frontend Vitest suite (API production/demo, 204, disconnected errors, WS validation/bounded buffer, privacy masking)
- [x] Playwright browser smoke tests (production disconnected, demo dashboard/map/fleet, privacy, PWA)
- [x] Docker Compose build, health, fresh-volume startup, restart persistence
- [x] Measured resource usage and documented unverified items

## Architectural Decisions

1. **Single-writer SQLite with WAL.** `aiosqlite` write connection serialized through a bounded queue; readers open short-lived connections. Batched transactions keep ingestion efficient on 2 CPU / 2 GB.
2. **Agents parse, backend normalizes/enriches.** Agents convert local log formats to a strict schema. The backend re-validates classification/action, redacts again, scopes IDs per server, applies GeoIP and stores.
3. **Dashboard auth is explicit and fail-closed.** `trusted_proxy` requires an allow-listed proxy CIDR, a shared proxy secret and an identity header. `token` mode is available for automation, disabled in production otherwise.
4. **Same-origin only by default.** No CORS unless explicitly configured. Nginx proxies `/api/*` and `/ws/*`; the backend publishes no port.
5. **Unknown geolocation is `XX` with zero coordinates and is excluded from map arcs.** No random or invented locations. IP reputation is disabled by default.
6. **Demo mode is frontend-local.** FastAPI always reports `demoMode: false`; demo data is never sent to or stored by the backend.
7. **Conservative classification.** 403 is not automatically a country block, 404 is not automatically an attack, 200 is not authentication, and generic TLS errors are informational, not mTLS rejections.
8. **Agent-supplied event IDs are server-scoped** before storage so identical log lines on two VPS nodes cannot collide.

## Verification Log

| Phase | Command / Check | Result |
| --- | --- | --- |
| 1 | `npm run lint` | pass |
| 1 | `npm run build` | pass (production PWA, 45 precache entries) |
| 2–4 | `cd backend && python -m pytest` | **20 passed** |
| 3–4 | `cd agent && python -m pytest` | **16 passed** |
| 5 | `npm test` (Vitest) | **11 passed** |
| 5–7 | Playwright (Docker Playwright image) | **4 passed**, screenshot test skipped without `SCREENSHOTS=1` |
| 6 | `docker compose build` | backend + frontend images built |
| 6 | Fresh `docker compose -p xlabfinal up -d --build` | both containers healthy |
| 6 | `GET /health` through frontend | `200 ok` |
| 6 | Unauthenticated `GET /api/overview` | `401` (fail closed) |
| 6 | Trusted proxy header create server | `201`, enrollment token returned |
| 6 | Agent enroll + events + heartbeat through Nginx | accepted, visible in analytics |
| 6 | WebSocket through Nginx + Caddy-style identity header | handshake accepted, event received |
| 6 | `docker compose restart` | servers/events persisted |
| 7 | Idle `docker stats` | backend ≈37 MB, frontend ≈5 MB |
| 7 | Agent RSS/CPU sample | ≈30 MB, ≈1% at 1 s test polling (default 2 s lower) |

## Remaining / Unverified

- MaxMind GeoLite2 databases and live remote VPS logs were not present in this environment; parsers/enrichment are verified with labeled synthetic fixtures and graceful no-GeoIP behavior.
- Caddy mTLS termination is deployment-specific and must be verified against the user's existing Caddy configuration.
- The default host port `8080` was occupied by an unrelated service in the verification environment, so Docker verification used `APP_PORT=18080`/`18081`.
- Real-world rate-limited firewall logging underreports traffic by design; the UI/docs state this limitation.
- `agent/install.sh` and `uninstall.sh` were syntax-checked and the agent CLI/service was exercised manually, but the systemd installer itself could not be executed in this container (no root/systemd). Verify on a disposable Debian/Ubuntu VM before rollout.
