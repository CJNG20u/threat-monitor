# xLab Threat Monitor — Production Hardening

Status: **COMPLETE**
Baseline release: `5a2a6fc` (initial production implementation)
Target: single-container FastAPI + React PWA behind the existing external Caddy.

## Hardening checklist

### Phase 1 — Authentication and security fixes
- [x] Remove Nginx-injected proxy secret path
- [x] Exact trusted proxy addresses (`/32` or `/128` only), no broad Docker/WireGuard trust
- [x] Constant-time proxy secret comparison
- [x] Single-header identity validation, length/control-character checks
- [x] Reject missing identity, missing/wrong secret, untrusted peer
- [x] Forwarded client IP headers are never used for trust
- [x] Production startup fails on missing/placeholder/short/low-diversity secrets
- [x] Authentication-disabled startup refused outside tests
- [x] Separate agent ingestion authorization boundary and private-peer restriction
- [x] Regression tests for spoofing and direct-access bypass

### Phase 2 — Nginx removal and single-container architecture
- [x] Remove Nginx container, template, entrypoint, Dockerfile/config
- [x] One multi-stage Dockerfile (Node build → Python runtime)
- [x] FastAPI serves PWA, hashed assets, manifest, service worker, icons, API, WebSocket, health
- [x] SPA fallback with API/WS/missing-static 404 protection
- [x] MIME types and immutable/no-store caching policy
- [x] Single non-root read-only container with persistent DB and GeoIP mounts
- [x] Liveness and readiness endpoints
- [x] Example external Caddy integration and test-only Caddy trust-boundary fixture

### Phase 3 — Agent reliability and ingestion
- [x] Per-event validation and partial batch acceptance
- [x] Per-event accepted/duplicate/rejected results
- [x] Bounded local quarantine for permanent rejections
- [x] No silent batch discard on 400/422
- [x] 413 batch splitting; minimum-batch quarantine; no infinite retry
- [x] Retry-After and jittered exponential backoff
- [x] Oversized event handling
- [x] Persistent queue/dropped/rejected/delivery failure/health counters
- [x] Checkpoints persisted only after durable queue commit
- [x] Bounded initial historical import
- [x] Journald cursor-expiry fallback
- [x] Content-based duplicate suppression across file/journald

### Phase 4 — Collectors, GeoIP, storage and backups
- [x] Caddy reverse-proxy failure and explicit geo-policy evidence
- [x] Firewall interface/source-destination/port/protocol and IPv4/IPv6 extraction
- [x] Rate-limited port-scan detection window
- [x] SSH/Fail2Ban handling retained
- [x] Atomic GeoIP update, validation, reload, age/status
- [x] Storage status endpoint, WAL-aware size, bounded vacuum strategy
- [x] Online backup, integrity validation, retention, restore safety
- [x] Agent installer version reporting/idempotent restart

### Phase 5 — Dashboard health and frontend integration
- [x] Agent version, last delivery, queue/dropped/rejected/failure reporting
- [x] Collector configured/active state and missing permission/file warnings
- [x] Process status separated from collector status
- [x] WebSocket reconnect resync and frontend deduplication
- [x] Observed-telemetry source labels on Overview
- [x] Privacy mode extended to destination IPs and JSON exports
- [x] Existing design/palette/pages/map/PWA preserved

### Phase 6 — Tests, performance and documentation
- [x] Backend tests incl. partial batches, concurrency, rate limiter, static, headers, auth
- [x] Agent tests incl. quarantine, checkpoints, content dedupe, Caddy/system fixtures
- [x] Temporary Caddy trust-boundary integration test
- [x] Single-container Docker build/health verification
- [x] Documentation updated for single-container/Caddy/WireGuard/backup/security
- [x] Final full test run

## Verification log

| Check | Result |
| --- | --- |
| `npm run lint` | pass |
| `npm test` | 11 passed |
| `npm run build` | pass; PWA generated |
| `cd backend && python -m pytest` | 40 passed |
| `cd agent && python -m pytest` | 30 passed |
| Playwright browser suite | 4 passed, screenshot test skipped without `SCREENSHOTS=1` |
| Temporary Caddy trust test | passed (`through_caddy=200`, `direct_spoof=403`) |
| Single-container `docker compose build` | pass |
| Compose health (`/health`, `/ready`) | pass; DB/writer/initialization ready |
| Unauthenticated API | 403 fail-closed |
| Agent enrollment, event ingestion, partial rejection | pass |
| WebSocket through FastAPI | event received |
| Restart persistence | server/event persisted |
| Online backup + integrity check | pass |
| Restore + integrity check + restart | pass |
| Synthetic ingestion benchmark | 5,000 events in ~0.58 s (~8,700 events/s local loopback) |
| Idle container footprint | ~44 MB RSS, ~0.14% CPU after benchmark |
| Agent idle | ~30 MB RSS at 1 s test polling |
| Dependency audit | npm production audit: 0 vulnerabilities; backend `pip-audit`: no known vulnerabilities after upgrading FastAPI/Starlette/OpenTelemetry pins |

The benchmark is a local synthetic loopback test, not a production log-volume
promise. Real throughput depends on event size, database disk, retention and host
load.

## Remaining limitations

- Real MaxMind databases and live remote agents were not available in this
  environment; no-GeoIP behavior is verified, real enrichment is operator-tested.
- The actual external Caddy mTLS/geo/WireGuard deployment must be verified by the
  operator; the test-only Caddy fixture validates header overwrite/trust logic,
  not the production certificate chain.
- Rate-limited firewall logging underreports traffic by design.
- The systemd agent installer was syntax-checked and runtime-tested manually, but
  installing on a real Debian/Ubuntu host still requires operator verification.
- Synthetic benchmark numbers are environment-specific.

## mTLS Monitoring and Privacy Hardening

Status: **COMPLETE**

- [x] Successful client-certificate authentication events (access fingerprint evidence only)
- [x] Missing/invalid/expired/revoked/hostname mismatch mTLS categories
- [x] TLS handshake failure vs HTTP authentication distinction
- [x] Explicit geographic policy evidence support
- [x] Allowlisted Caddy runtime journal parsing; unrelated messages ignored
- [x] Raw journal messages never persisted/transmitted
- [x] Query parameters, JWT, cookies, authorization, certificate subjects/serials redacted
- [x] Runtime collection configurable
- [x] Dashboard labels renamed to Observed HTTP Requests / Allowed Events / Blocked Events
- [x] `No telemetry` state for unavailable mTLS monitoring
- [x] mTLS categories in Security Events and Caddy Analytics
- [x] Backend, agent, frontend and browser tests updated
- [x] Deployment and minimum Caddy logging documentation

Verification additions:

| Check | Result |
| --- | --- |
| Backend tests | 40 passed |
| Agent tests | 30 passed |
| Frontend tests | 11 passed |
| Caddy trust fixture | passed |
| Single-container Docker health | passed |

Remaining limitation: stock Caddy installations may not emit explicit CRL/revocation or hostname-authorization evidence. Such events remain unknown rather than being inferred.


## Review Corrections (mTLS)

- [x] mTLS availability now requires explicit per-server capability flags and active collectors; success and rejection monitoring are independent.
- [x] Ordinary Caddy HTTP events cannot enable mTLS availability (2,000-event regression test).
- [x] Generic certificate messages, CRL maintenance, signature verification and upstream/server certificate errors are no longer classified as client-certificate failures.
- [x] Successful mTLS HTTP requests remain in Caddy request totals, domains, status codes and latency because access events stay `source=Caddy`.
- [x] TLS handshake, HTTP-layer, hostname and geographic policy outcomes are distinguished through classification and `policy_reason`.
- [x] HTTP 495/496 no longer assert missing/invalid certificate types.
- [x] Source IP validation added to Caddy, firewall, SSH and Fail2Ban parsers.
- [x] Encoded path tokens, malformed structured fields and runtime token leakage are regression-tested.
- [x] Caddy `log_append` top-level `xlab_mtls_authenticated` boolean marker is the sole success signal; no status/header inference.
- [x] Production access-log filter excludes all request/response headers and TLS certificate metadata.
- [x] Success-only monitoring reports rejected-handshake metrics as `No telemetry`, not zero.
- [x] Caddy `log_append` top-level `xlab_mtls_authenticated` boolean/string marker is the only success evidence; response headers are ignored.
- [x] Production access-log filter excludes all request/response headers and certificate metadata.
- [x] Caddy boolean certificate-authentication marker and privacy-safe filter configuration documented.

## Dashboard mTLS Reporting Fix

- [x] Successful mTLS reporting is driven by classification/authentication evidence, not `source=mTLS`.
- [x] Overview and Caddy Analytics expose successful mTLS authentication metrics while access events remain `source=Caddy`.
- [x] Frontend success and rejection availability are independent; success monitoring can be active while rejection monitoring is disabled.
- [x] Disabled monitoring is distinguished from a configured but unhealthy collector.
- [x] Production-shaped regression test covers access success monitoring active, rejection monitoring disabled and `caddy_runtime` absent with 412 successful requests.

## Missing Client Certificate Monitoring

- [x] Caddy access parser accepts only top-level `xlab_mtls_missing` boolean/string `true`.
- [x] Missing-client-certificate classification requires both the marker and `status=0`.
- [x] Events are `source=Caddy`, `action=blocked`, `auth_method=mtls-cert`, `auth_outcome=failure`, `policy_reason=missing_client_certificate`.
- [x] Independent `caddy_mtls_missing_monitoring` capability works without Caddy runtime logging.
- [x] Overview replaces the Rejected mTLS Handshakes card with Missing Client Certificate / Blocked requests.
- [x] Caddy Analytics, Security Events, live events and the Live Threat Map consume the new classification.
- [x] Availability is scoped by server and requires a fresh agent heartbeat.
- [x] Tests cover true/false/absent markers, ordinary aborts, 403, successful mTLS and independent capabilities.
- [x] Caddy marker ordering, PWA/geographic exclusions and privacy constraints are documented.

Verification: backend **40 passed**, agent **30 passed**, frontend **11 passed**, Playwright **4 passed / 1 screenshot-generation skipped**, Caddy fixture and single-container Docker health passed.

## Public Release Preparation

See [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) for the current release
gate, completed security/installation work, unresolved risks and deployment
instructions. The later release-candidate verification is backend **47 passed**,
agent **30 passed**, frontend **15 passed**, Playwright **4 passed / 1 screenshot
test skipped**, plus Docker first-run setup, listener isolation, backup/restore and
Caddy trust-boundary checks.
