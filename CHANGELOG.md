# Changelog

All notable changes are documented here. The project follows semantic
versioning once a stable release is approved.

## Unreleased — production-readiness preparation

### Added

- When the live stream is blocked or goes silent, the dashboard reconnects by
  itself and checks for new events every 10 seconds until the stream is back.
- TV dashboard for Android TV and other television browsers: one-screen layout,
  arrow-key and OK/Back remote control, and a low-power map. It is detected
  automatically and served by the same container; phones and computers are
  unchanged. `?tv=1` forces it, `?tv=0` turns it off, `?tv=auto` detects again.
- Compact, native-app-like mobile redesign: three-column command-center KPI
  cards, global filters in the navigation drawer, condensed map with expandable
  controls, mobile event cards, expandable server diagnostics, safe-area-aware
  navigation and mobile Playwright coverage at 320-430 px.
- First-run setup token and standalone local administrator authentication.
- Salted scrypt password hashing, opaque server-side sessions, session expiry,
  CSRF protection, login/setup rate limiting, password change and logout.
- Isolated dashboard and agent listeners with route boundaries.
- One-time setup wizard in the PWA, local login screen and session logout.
- Streaming request-body limit independent of `Content-Length`.
- Agent credential rotation regression coverage.
- Optional trusted reverse-proxy authentication remains supported.
- Multi-architecture AMD64/ARM64 GHCR release workflow for version tags.
- Dependency audit, container vulnerability scan and CycloneDX SBOM workflow.
- QUICKSTART, SECURITY, CONTRIBUTING, LICENSING, upgrade and performance docs.
- Reproducible SQLite benchmark script for low-resource VPS checks.

### Changed

- New installations default to `DASHBOARD_AUTH_MODE=local`.
- Docker Compose now uses separate container ports for dashboard and agent
  listeners (`8000` and `8001`).
- Agent installer places the Python package at the install root, sets
  `PYTHONPATH`, and grants log groups only for detected/enabled collectors.
- Documentation no longer requires Caddy, WireGuard, Proxmox, Cloudflare, mTLS
  or MaxMind for a basic deployment.

### Security

- Agent ingestion can no longer reach the public dashboard listener.
- Dashboard APIs are not served on the agent listener.
- Setup and login are rate-limited; failed logins do not reveal account
  existence.
- Session tokens are hashed in the database; cookies are HttpOnly, SameSite=Lax
  and Secure in production.
- Chunked request bodies are bounded even without a truthful Content-Length.

### Preserved

- Existing dashboard design, live threat map, PWA support, privacy mode,
  historical database schema/data, mTLS telemetry, GeoIP, retention and server
  management.
- Existing trusted-proxy deployments continue to work when explicitly selected.

## 1.0.0

- Initial private/self-hosted build with Caddy, firewall, SSH, Fail2Ban,
  GeoIP, mTLS success and missing-client-certificate telemetry.
