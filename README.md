# xLab Threat Monitor

**See the traffic. Understand the threat.**

Self-hosted Progressive Web Application (PWA) cybersecurity dashboard designed to monitor incoming internet traffic, blocked firewall connections, Caddy reverse proxy requests, mTLS handshake rejections, SSH activity, and suspicious traffic patterns across multiple remote Linux VPS servers.

---

## Features

- **Real-Time Global Threat Map (MapLibre GL JS)**: Local Natural Earth vector country boundaries (no external map tile dependency), dynamic country volume heatmap, animated curved threat arcs (red blocked, amber suspicious, emerald allowed), glowing protected VPS markers, click-to-inspect markers/countries, fullscreen mode, pause/resume, and speed controls.
- **9 Modular Lazy-Loaded Views**: Overview, Live Threat Map, Virtualized Security Events Feed (with CSV/JSON export & inspection drawer), Caddy Analytics, Firewall Analytics, SSH Activity, IP Intelligence, VPS Servers (with Add Server agent configuration wizard), and Settings.
- **Privacy Mode**: One-click redaction in the top bar masks source IPs, VPS IPs, hostnames, domains, and precise city locations for safe screenshots.
- **Installable PWA**: Android, iOS, and Desktop support with dark splash screen, offline app shell, and strict `NetworkOnly` service worker policy for `/api/*` and `/ws/*` so sensitive telemetry is never cached.
- **FastAPI-Ready Architecture**: Centralized typed REST client (`src/services/api.ts`) and exponential-backoff WebSocket client (`src/services/websocket.ts`) prepared for same-origin deployment behind Caddy + mTLS.

---

## Quick Start (Local Development)

```bash
cp .env.example .env
npm install
npm run dev
```

Open `http://localhost:3000`. By default, `VITE_DEMO_MODE=true` enables realistic simulated telemetry across 5 VPS servers.

---

## Production Docker Deployment (Proxmox LXC / Linux VPS)

1. Copy and configure environment variables:
   ```bash
   cp .env.example .env
   ```
   For production with your FastAPI backend behind the same Caddy domain, set:
   ```env
   VITE_API_BASE_URL=""
   VITE_WS_BASE_URL=""
   VITE_DEMO_MODE="false"
   APP_PORT="8080"
   ```

2. Build and start the hardened non-root container:
   ```bash
   docker compose up -d --build
   ```

3. Verify container health:
   ```bash
   curl -fsS http://127.0.0.1:8080/health
   ```

---

## Caddy Reverse Proxy + mTLS Example

Because xLab Threat Monitor uses same-origin `/api/*` and `/ws/events` paths by default, it drops cleanly behind an existing Caddy mTLS configuration without exposing ports publicly:

```caddyfile
monitor.example.com {
    tls {
        client_auth {
            mode require_and_verify
            trust_pool file /etc/caddy/certs/xlab-ca.pem
        }
    }

    handle /api/* {
        reverse_proxy 127.0.0.1:8000
    }

    handle /ws/* {
        reverse_proxy 127.0.0.1:8000
    }

    handle {
        reverse_proxy 127.0.0.1:8080
    }
}
```

---

## Prepared FastAPI Backend Endpoints

- `GET /api/overview`
- `GET /api/events`
- `GET /api/events/live`
- `GET /api/analytics/countries`
- `GET /api/analytics/ports`
- `GET /api/analytics/traffic`
- `GET /api/analytics/caddy`
- `GET /api/analytics/firewall`
- `GET /api/analytics/ssh`
- `GET /api/servers`
- `GET /api/servers/{id}`
- `GET /api/ip/{address}`
- `GET /api/settings`
- `PUT /api/settings`
- `WS /ws/events`

> **Note**: Demonstration mode is only active when explicitly enabled. When connected to a live FastAPI backend, unreachable endpoints display an explicit connectivity panel instead of silently substituting simulated data.
