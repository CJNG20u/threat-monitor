# Security policy

## Reporting a vulnerability

Do not open a public issue for an undisclosed vulnerability. Contact the
repository owner privately through GitHub security advisories or the maintainer
contact published in the repository profile. Include affected version, impact,
reproduction steps and any suggested fix. Please allow time for a coordinated
fix before disclosure.

## Supported versions

Security fixes are applied to the latest release tag and `main`. Older release
images are not maintained indefinitely. Operators should subscribe to repository
releases and review `CHANGELOG.md`.

## Authentication modes

| Mode | Use |
| --- | --- |
| `local` | Standalone deployment with a local administrator, scrypt password hash and opaque server-side session. |
| `trusted_proxy` | An authenticating reverse proxy injects an identity and a shared proxy secret over an exact trusted peer. |
| `token` | API automation only. Not suitable for an interactive browser dashboard. |
| `disabled` | Test environments only; refused in production. |

Local mode is the default for new installations. First-run setup requires a
one-time setup token. Login attempts are rate-limited per source IP and username.
Sessions expire, can be revoked, are bounded per user and require a CSRF header
for mutating requests.

## Deployment hardening

- Bind the dashboard and agent listeners to loopback or a private network. The
  agent listener must never be internet-facing.
- Keep `BIND_ADDRESS` and `AGENT_BIND_ADDRESS` separate and publish only the
  ports you need.
- Use TLS at a reverse proxy or a private tunnel. The app does not terminate TLS.
- Set `DASHBOARD_SETUP_TOKEN` or complete setup immediately after first start.
- Generate secrets with a cryptographically secure random source. Never use the
  placeholders from `.env.example`.
- Use `DASHBOARD_PROXY_SECRET` only in `trusted_proxy` mode, with exact peer
  addresses in `TRUSTED_PROXY_ADDRESSES`.
- Keep `TRUSTED_PROXY_ADDRESSES` and `AGENT_ALLOWED_ADDRESSES` as exact hosts or
  intentional private networks; never trust forwarded client IP headers for
  authentication.
- Run from the supplied non-root, read-only container with dropped capabilities.
  If running bare-metal, use a dedicated unprivileged account and a read-only
  application directory.
- Back up the database and `.env` securely. Telemetry may contain source IPs,
  domains, usernames and paths even after redaction. Encrypt backups.
- Rotate agent credentials after staff changes or suspected compromise. Revoking
  a credential stops ingestion immediately.
- Do not enable Caddy request-body/header/query logging without the documented
  privacy filter.

## Data handling

The agent and backend redact credential-like fields, JWTs, cookies,
authorization headers, query values, certificate subjects/serials and private
key material. Raw Caddy runtime messages are not persisted. Redaction is
defence-in-depth, not a substitute for restricting access to telemetry.

## Dependency and container scanning

CI runs frontend and Python tests, dependency audits, a container vulnerability
scan and SBOM generation. Release images are built for AMD64 and ARM64 only from
a tag after verification. A passing scan does not prove a deployment is secure;
operators remain responsible for host hardening, firewall policy, TLS, backups
and access control.

## Scope and limitations

This project is a self-hosted observability dashboard, not an intrusion
prevention system. It reports observed telemetry and conservative
classifications. It does not confirm an attack, block traffic by itself, or
replace host firewalls, IDS/IPS, endpoint protection or incident response.
See `docs/METRICS.md` and `PRODUCTION_READINESS.md` for telemetry limitations.
