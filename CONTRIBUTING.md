# Contributing

## Development setup

Requirements: Python 3.13, Node.js 22, npm, Docker (for end-to-end checks).

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
pip install -r agent/requirements-dev.txt
npm ci
```

Run the backend from `backend/` and the frontend with `npm run dev`. For a local
production-like run, build the frontend and use `docker compose up --build`.

## Tests

```bash
cd backend && python -m pytest
cd agent && python -m pytest
npm run lint
npm test
npm run build
npx playwright test
bash -n agent/install.sh
python scripts/benchmark.py --events 20000
```

Run the temporary Caddy integration fixture only when Docker is available:

```bash
XLAB_IMAGE=threat-monitor-app:latest ./tests/integration/caddy_trust_test.sh
```

## Code and security expectations

- Keep the agent read-only. It must not modify Caddy, SSH, firewall, CRL or
  system configuration.
- Never persist raw log lines, request bodies, authorization headers, cookies,
  JWTs, query values, certificate subjects/serials or private keys.
- Treat all telemetry as untrusted input. Bound sizes, queues and output.
- Preserve authentication and listener boundaries. Dashboard and agent routes
  must remain isolated.
- Add regression tests for security-sensitive changes.
- Do not introduce mandatory paid services, external telemetry or cloud
  dependencies.
- Keep the existing visual language and PWA behaviour unless the change is
  explicitly a design task.

## Commit and release flow

Use focused commits with an imperative summary. Update `CHANGELOG.md` for
user-visible changes. A release tag matching `APP_VERSION` drives the multi-arch
image workflow. Do not publish a stable release until the readiness checklist in
`PRODUCTION_READINESS.md` has no open critical items.

By contributing, you agree that your contribution is licensed under the project
license once the owner approves it. Until then, discuss licensing with the owner.
