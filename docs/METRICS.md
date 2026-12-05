# Metric definitions

All metrics come from stored telemetry in the selected time window and optional
server filter. Empty databases return zero/empty values. Nothing is fabricated.
The previous equal-length time window is used only for real comparison values;
if the previous window is empty, percentage change is `0`.


## Reading counts safely

These terms are deliberately distinct:

- **Observed HTTP Requests** — HTTP records present in Caddy access logs. This is
  not a count of unique visitors, attacks or blocked traffic.
- **Security Events** — stored telemetry classified by evidence. A classification
  is a conservative interpretation, not a confirmed incident.
- **Blocked Events / Blocked Requests** — events where the observed action was a
  denial (`blocked`), or a documented explicit marker such as a missing-client
  certificate. Generic HTTP failures and 495/496 are not automatically attributed
  to a certificate cause.
- **Confirmed attacks** — never asserted by this product. Only an operator,
  correlated evidence or a separate IDS/IPS can confirm an attack.

Log sampling, rate limiting, firewall logging configuration, retention, agent
outages and missing datasets can all undercount reality. GeoIP is approximate.
Treat dashboards as evidence for investigation, not proof.

## Overview

| Metric | Definition |
| --- | --- |
| Observed HTTP Requests | Events with `source = Caddy` (HTTP requests observed by Caddy). Firewall packets and SSH attempts are separate. |
| Blocked Events | Events with `action = blocked` across telemetry sources. Includes firewall blocks, mTLS certificate failures, explicit HTTP denials and Fail2Ban bans. |
| Allowed Events | Events with `action = allowed` (explicit Caddy allowed responses, accepted authentication, explicit firewall accepts). |
| Unique Source IPs | Distinct observed source IPs across all events. |
| Countries Detected | Distinct non-`XX` GeoIP country codes. |
| Failed Auth Attempts | SSH authentication failures + explicit Caddy HTTP authentication failures (401/evidence). |
| Successful mTLS Authentications | Events with classification `mTLS authentication success` or explicit client-certificate success authentication fields. Counted from classification/authentication evidence, never from `source=mTLS` alone. Access-log events remain `source=Caddy` and stay in Observed HTTP Requests. |
| Missing Client Certificate | Access events carrying the explicit Caddy `xlab_mtls_missing` marker **and** `status=0`, classified `mTLS missing client certificate`. Status 0 alone, 403, generic TLS errors, and permitted unauthenticated PWA or geographic denials are excluded. |
| Rejected mTLS Handshakes | Historical/API-compatible count of events classified with mTLS certificate failure evidence. The Overview card is replaced by Missing Client Certificate. |
| Online VPS Servers | Configured servers whose last heartbeat is within `HEARTBEAT_ONLINE_SECONDS` (default 90 s). The displayed “% healthy” is online/total. |

Trends are actual per-bucket counts. The online-server sparkline reflects the
current health value, not a historical claim. The Overview API also returns a
`telemetry` source count map; zeros are labeled “not observed” in the UI so
unavailable telemetry is distinguishable from an unobserved-but-configured
source. Collector availability is shown separately on the VPS page. mTLS success,
missing-certificate and rejection monitoring expose independent
`success_available`, `missing_available` and `rejection_available` flags plus
`active`, `disabled` and `unavailable` states, so a disabled capability is not
confused with an unhealthy or stale collector or with active monitoring that
observed zero events.

## Caddy analytics

- **Total requests** — Caddy access events in the window (optionally domain).
- **Requests/sec** — total requests divided by window duration.
- **Allowed/denied** — denied includes `action=blocked` or status 401/403/429;
  allowed is total minus denied.
- **Unique visitors** — distinct Caddy source IPs.
- **Auth failures** — Caddy events with explicit `auth_outcome` failure/denied
  or HTTP 401.
- **Successful mTLS** — HTTP requests with explicit client-certificate
  authentication evidence (classification `mTLS authentication success`), not
  inferred from HTTP status, response headers or `source=mTLS`.
- **Missing Client Certificate** — blocked access events with the explicit Caddy
  `xlab_mtls_missing` marker and `status=0`. This metric is independent of
  success monitoring and does not require runtime logging.
- **mTLS rejections** — explicit mTLS certificate-failure events in the window. Successful client certificate events and certificate failure categories are shown separately. The Caddy page displays `No telemetry` when the Caddy collector is unavailable or when the agent has not explicitly enabled the relevant mTLS capability flag, distinct from active monitoring with zero failures. Success monitoring and rejection monitoring are reported independently. Ordinary HTTP events do not make mTLS telemetry “available.”
- **Country restrictions** — only events explicitly classified as country
  restrictions from reliable evidence; a 403 is not automatically counted.
- **Average/P95** — actual recorded `response_time_ms` values (P95 uses ordered
  offsets, not interpolation).
- **Status distribution** — grouped observed HTTP statuses.
- **Top paths/domains/methods/countries** — grouped observations.
- **Suspicious patterns** — counts of conservative path-pattern matches; action
  text is only “Blocked” when a denial status was actually observed.
- **Response-time series** — per-bucket actual percentiles.

## Firewall analytics

- **Total blocked** — `source=Linux firewall` and `action=blocked`.
- **TCP/UDP blocked** — grouped protocol.
- **Unique sources** — distinct source IPs in firewall events.
- **Suspected port scans** — source IPs with at least
  `PORT_SCAN_DISTINCT_PORTS` distinct destination ports in the selected range.
  This is a heuristic, not a confirmed incident.
- **Peak events/min** — maximum firewall event count in any one-minute bucket.
- **Top ports/sources/countries** — grouped firewall observations.
- **Blocked over time** — per-bucket TCP/UDP counts plus events from scanner IPs.

Unlogged traffic is not counted; rate-limited firewall logging can underreport.

## SSH analytics

- **Failed logins** — `SSH authentication failure` events.
- **Successful logins** — `Successful authentication` events.
- **Unique source IPs** — distinct source IPs with SSH failures.
- **Suspected brute-force IPs** — source IPs with at least
  `SSH_BRUTEFORCE_THRESHOLD` failures in the last
  `SSH_BRUTEFORCE_WINDOW_MINUTES` of the selected window.
- **Fail2Ban banned IPs** — distinct IPs with explicit `Fail2Ban ban` events.
- **Banned status** — only shown as “Banned (Fail2Ban)” when a matching ban
  event exists; otherwise “Active Probe”.
- **Expiry** — “Unknown” unless explicitly present in log evidence.

## IP intelligence

- Aggregates events for the entered IP over the retention window.
- `firstSeen`, `lastSeen`, total/blocked/suspicious/allowed counts are actual.
- Targeted servers/ports/classifications are distinct observed values.
- 24-hour activity history uses actual 2-hour buckets.
- `geo.hasLocation=false` for private/reserved/unknown addresses; coordinates are
  reported as 0 only as an explicit “no location” placeholder and are excluded
  from maps.
- External reputation score is always `null` unless a real backend provider is
  configured; it is `null` by default.

## Servers

- `incomingTraffic24h` — all stored events for the server in the last 24 h.
- `blockedConnections24h` — `action=blocked` for that server in the last 24 h.
- CPU/RAM/disk/uptime come from the latest heartbeat.
- `status`: online ≤ 90 s, degraded ≤ 300 s, otherwise offline (configurable).
- `agentStatus`: connected/reconnecting/disconnected follows the same thresholds.
- Service statuses are process-level checks from the agent's read-only
  `systemctl is-active` calls. Collector health is separate: a running Caddy
  process does not mean Caddy logs are being collected.
- Agent health reports queue depth, dropped events, rejected/quarantined events,
  delivery failures, last delivered event and per-collector configured/active
  state plus missing-file/permission details.

## Time ranges

- `1h`: 12 buckets of 5 minutes.
- `24h`: 24 buckets of 1 hour.
- `7d`: 14 buckets of 12 hours.
- `30d`: 15 buckets of 2 days.
- `custom`: 24 equal buckets over the requested date range (max 366 days).

Custom date bounds are interpreted in UTC; a date-only end includes the whole
day.
