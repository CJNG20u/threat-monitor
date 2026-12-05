# Production readiness report

**Status:** release candidate — **not yet declared production-ready**.

This document records the audit and implementation work, the remaining risks and
the exact checks an owner must complete before publishing a stable release. It is
deliberately conservative: passing automated tests does not prove a deployment is
secure.

## Scope and constraints

- Preserve the approved dashboard, live map, PWA, privacy mode, telemetry
  classifications and historical SQLite data.
- No mandatory paid service, external telemetry or cloud dependency.
- No change to live production Caddy, certificate validation, CRL, firewall,
  PWA exceptions or authentication policy.
- No stable release was tagged or published by this work.

## Completed

### Phase 1 — Security and reliability

- [x] Audited dashboard, agent and WebSocket authentication/authorization paths.
- [x] Added standalone local administrator authentication:
  - one-time first-run setup token;
  - salted scrypt password hashing;
  - opaque server-side sessions with hashed tokens;
  - HttpOnly, SameSite=Lax, production-Secure cookies;
  - CSRF header on all mutating local-session requests;
  - login rate limiting per source IP and username;
  - setup rate limiting;
  - session expiry, bounded live sessions, logout and password change.
- [x] Preserved optional `trusted_proxy` and `token` modes.
- [x] Separated dashboard (`8000`) and agent (`8001`) listeners in one process.
- [x] Enforced route isolation: dashboard returns 404 for `/api/agent/*`; agent
  listener serves only agent/health/version routes.
- [x] Added streaming request-body enforcement independent of `Content-Length`.
- [x] Retained bounded ingestion queues, WebSocket queues, rate limiters and
  maintenance batches.
- [x] Agent credential rotation and revocation verified with regression tests.
- [x] Fixed agent installer package layout (`/opt/xlab-agent`, `PYTHONPATH`).
- [x] Made optional log groups conditional on detected/enabled collectors.
- [x] Preserved non-root/read-only container, dropped capabilities and
  `no-new-privileges`; added a PID limit.
- [x] Added session/cookie/CSRF fields to log redaction patterns.
- [x] Added absolute and idle session expiry plus headless `create-admin` and
  `reset-password` recovery commands.
- [x] Added authentication, listener-isolation, CSRF, rate-limit, streaming-limit,
  rotation, migration and redaction regression tests.

### Phase 2 — Installation and onboarding

- [x] First-run setup token and setup API/wizard.
- [x] Standalone local login, session-aware API client and logout/password UI.
- [x] Optional trusted reverse-proxy mode kept, not required.
- [x] Docker Compose remains single-container and simple.
- [x] Existing guided server registration, one-time enrollment, rotation and
  revocation retained.
- [x] Installer detects Caddy, SSH and firewall capabilities and grants only
  needed groups.
- [x] GeoIP remains optional; guided MaxMind download script and automatic reload
  retained.
- [x] Caddy, WireGuard, Proxmox, Cloudflare and mTLS are no longer required for a
  basic deployment. Documentation calls them optional.

### Phase 3 — Maintenance

- [x] Configurable retention (`RETENTION_DAYS`, UI setting).
- [x] Storage limit (`DATABASE_MAX_MB`), bounded deletion and rare VACUUM.
- [x] Manual maintenance endpoint and system status.
- [x] SQLite online backup and validated restore scripts.
- [x] GeoIP atomic download/update script and reload loop.
- [x] Additive migration `004_local_auth` and repeatable migration test.
- [x] Application and agent upgrade guide.
- [x] Reproducible low-resource benchmark script.

### Phase 4 — Public distribution

- [x] Version-tag multi-arch GHCR release workflow (AMD64/ARM64).
- [x] Release verification job (frontend, backend, agent, installer syntax,
  version/tag match).
- [x] Blocking dependency audit workflow.
- [x] Container vulnerability scan and CycloneDX SBOM workflow.
- [x] Professional README, QUICKSTART, SECURITY, CHANGELOG and CONTRIBUTING.
- [x] Dependency license audit and Apache-2.0 proposal for owner approval.
- [x] Observed requests, events, blocked requests and confirmed attacks explicitly
  distinguished.
- [x] Telemetry limitations documented.

## Verification performed

| Check | Result |
| --- | --- |
| Backend pytest (including auth/listener/CSRF/migration tests) | 47 passed |
| Agent pytest | 30 passed |
| Frontend Vitest | 15 passed |
| TypeScript | pass |
| Production build | pass |
| Playwright | pass (screenshot test skipped unless enabled) |
| Dual-listener manual check | dashboard/agent health 200; cross-route 404 |
| Local first-run token permissions | `0600`, owned by app user |
| Docker first-run setup + CSRF check | setup/login session OK; write without CSRF 403, with CSRF 200 |
| Backup and restore scripts | backup integrity OK; restore and `/ready` OK |
| Admin recovery CLI | `create-admin` and `reset-password` executed |
| Caddy trust-boundary fixture | pass |
| Single-container Docker health | pass |
| `npm audit --omit=dev --audit-level=high` | 0 vulnerabilities |
| Installer and maintenance script syntax | pass |
| Benchmark | recorded in `docs/PERFORMANCE.md` |
| GitHub Actions CI | pass |
| Security scanning workflow (dependency audits, Trivy, SBOM) | pass |

## Open items before a stable release

These are not silently declared complete:

1. **Owner license approval.** Apache-2.0 is proposed in `LICENSING.md`; no
   `LICENSE` file was applied.
2. **Real VPS benchmark.** Run `scripts/benchmark.py` and a soak test on the
   target 1 vCPU/1 GB class hardware and record measured ingest/query/RSS.
3. **Independent security review.** Internal tests are not a substitute for an
   external review or penetration test.
4. **ARM64 image execution test.** The release workflow builds both architectures;
   it has not been executed on real ARM64 hardware in this environment.
5. **Ongoing base-image review.** The current image scan passes after refreshing
   Debian packages and removing unused Python tooling. Continue reviewing base
   image updates before each tag; new CVEs can appear at any time.
6. **Backup/restore drill on the real host.** Scripts exist and should be rehearsed
   with production-sized data and encrypted storage.
7. **GeoIP scheduling.** Cron/systemd scheduling is documented; no scheduler is
   installed automatically because it would modify the host.
8. **MFA.** There is no TOTP/WebAuthn. Password recovery exists through the
   headless `reset-password` CLI, but there is no self-service reset flow.
9. **Login audit log/alerting.** Authentication failures are rate-limited and
   logged generically, but no dedicated security-event stream or lockout alert is
   exposed on the dashboard.
10. **CSRF rotation.** Absolute and idle session expiry exist, but CSRF tokens are
    not periodically rotated.
11. **Automated end-to-end setup/login test.** Backend auth and frontend gate are
    tested separately; the Docker health job does not perform a real browser setup.
12. **Image signing/attestations.** SBOM and provenance are requested, but
    cosign/Sigstore verification is not yet part of operator instructions.

## Compatibility risks

- New installations default to `DASHBOARD_AUTH_MODE=local`. Existing deployments
  must explicitly keep `trusted_proxy` or `token` and their secrets.
- Host mappings must target container ports `8000` (dashboard) and `8001`
  (agents). A mapping that sends the agent host port to `8000` will expose the
  dashboard wrapper instead.
- Production `Secure` cookies require HTTPS. Trusted plain-HTTP loopback/LAN
  deployments must set `SESSION_COOKIE_SECURE=false`.
- First-run token is written under `/data/db/setup-token`; the database volume must
  be writable by UID 10001.
- `pycountry` is LGPL-2.1 and should remain an unmodified installed dependency.
- Existing data is preserved; migration 004 only adds tables. Always back up
  before upgrade.
- The frontend now fails closed when the authentication endpoint is unreachable;
  demonstration mode remains available explicitly from the error screen.

## Deployment instructions

See [QUICKSTART.md](QUICKSTART.md) and [docs/UPGRADING.md](docs/UPGRADING.md).
Summary:

```bash
cp .env.example .env
# review bind addresses; use HTTPS or explicitly allow trusted HTTP cookies
docker compose up -d --build
docker compose exec app cat /data/db/setup-token
# open the dashboard, create the administrator, add a server, enroll the agent
curl -fsS http://127.0.0.1:8000/ready
```

Do not publish `AGENT_PORT` publicly. Normal upgrades require a backup, pull or
image tag change, `docker compose up -d`, and a `/ready`/login/telemetry check.

## Release gate

A stable release should not be tagged until items 1–4 above are closed and the
owner accepts the residual items. The repository is a **release candidate**, not
an audited security product.
