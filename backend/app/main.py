"""FastAPI application for xLab Threat Monitor.

The application serves the compiled React PWA, REST API, WebSocket endpoint
and health endpoints from a single process. There is no Nginx in production.
"""

from __future__ import annotations

import asyncio
import logging
import mimetypes
import re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response

from .auth import SlidingWindowLimiter, parse_networks
from .config import APP_VERSION, Settings
from .database import Database
from .event_writer import EventWriter
from .geoip import GeoIPService
from .logging_config import configure_logging
from .realtime import RealtimeHub
from .retention import RetentionManager
from .routers import agents, dashboard, ws

logger = logging.getLogger(__name__)

_NO_CACHE = "no-cache, no-store, must-revalidate, max-age=0"
_IMMUTABLE = "public, max-age=31536000, immutable"
_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]+$")


def _csp(host: str = "") -> str:
    connect = "'self'"
    if host and _HOST_RE.fullmatch(host):
        connect = f"'self' ws://{host} wss://{host}"
    return (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self'; "
        f"connect-src {connect}; "
        "worker-src 'self' blob:; "
        "manifest-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )


def _cache_policy(path: str) -> str:
    if path.startswith("/api/") or path.startswith("/ws/"):
        return _NO_CACHE
    if path.startswith("/assets/"):
        return _IMMUTABLE
    if path in {
        "/",
        "/index.html",
        "/sw.js",
        "/registerSW.js",
        "/manifest.webmanifest",
        "/health",
        "/ready",
        "/api/version",
    }:
        return _NO_CACHE
    return "public, max-age=86400"


def _safe_static_path(root: Path, relative: str) -> Path | None:
    try:
        candidate = (root / relative).resolve()
        resolved_root = root.resolve()
        if candidate != resolved_root and resolved_root not in candidate.parents:
            return None
        return candidate
    except (OSError, RuntimeError):
        return None


def _mime_type(path: Path) -> str:
    if path.suffix == ".webmanifest":
        return "application/manifest+json"
    if path.suffix == ".js":
        return "text/javascript; charset=utf-8"
    if path.suffix == ".css":
        return "text/css; charset=utf-8"
    if path.suffix == ".svg":
        return "image/svg+xml"
    guessed, _ = mimetypes.guess_type(path.name)
    return guessed or "application/octet-stream"


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or Settings.from_env()
    configure_logging(resolved.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = resolved
        app.state.started_at = datetime.now(timezone.utc)
        app.state.trusted_proxy_networks = parse_networks(
            resolved.trusted_proxy_addresses
        )
        app.state.agent_allowed_networks = parse_networks(
            resolved.agent_allowed_addresses
        )
        app.state.dashboard_limiter = SlidingWindowLimiter(
            resolved.dashboard_requests_per_minute,
            max_keys=resolved.rate_limit_max_keys,
        )
        app.state.agent_ip_limiter = SlidingWindowLimiter(
            resolved.event_requests_per_minute * 10,
            max_keys=resolved.rate_limit_max_keys,
        )
        app.state.enroll_limiter = SlidingWindowLimiter(
            resolved.enrollment_requests_per_minute,
            max_keys=resolved.rate_limit_max_keys,
        )
        app.state.event_limiter = SlidingWindowLimiter(
            resolved.event_requests_per_minute * 10,
            max_keys=resolved.rate_limit_max_keys,
        )
        app.state.heartbeat_limiter = SlidingWindowLimiter(
            resolved.heartbeat_requests_per_minute * 4,
            max_keys=resolved.rate_limit_max_keys,
        )
        db = Database(resolved.db_path)
        await db.initialize()
        app.state.db = db
        geoip = GeoIPService(resolved.geoip_dir, resolved.geoip_enabled)
        geoip.open()
        app.state.geoip = geoip
        hub = RealtimeHub(resolved)
        app.state.hub = hub
        writer = EventWriter(
            db,
            on_written=lambda server_id, rows: hub.publish_rows(server_id, rows),
        )
        await writer.start()
        app.state.writer = writer
        retention = RetentionManager(db, resolved, writer)
        await retention.start()
        app.state.retention = retention
        for row in await db.fetchall("SELECT * FROM servers"):
            hub.set_server(row)
        geoip_task = asyncio.create_task(
            _geoip_reload_loop(geoip, resolved.geoip_reload_seconds),
            name="geoip-reload",
        )
        limiter_task = asyncio.create_task(
            _limiter_cleanup_loop(app), name="limiter-cleanup"
        )
        logger.info(
            "xLab Threat Monitor started version=%s auth_mode=%s "
            "trusted_proxy_addresses=%s",
            APP_VERSION,
            resolved.dashboard_auth_mode,
            ",".join(resolved.trusted_proxy_addresses),
        )
        try:
            yield
        finally:
            geoip_task.cancel()
            limiter_task.cancel()
            for task in (geoip_task, limiter_task):
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            await retention.stop()
            await writer.stop()
            await hub.close_all()
            geoip.close()
            await db.close()
            logger.info("xLab Threat Monitor stopped")

    app = FastAPI(
        title="xLab Threat Monitor API",
        version=APP_VERSION,
        docs_url="/docs" if resolved.environment.lower() == "development" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if resolved.environment.lower() == "development" else None,
        lifespan=lifespan,
    )

    if resolved.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=resolved.allowed_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "DELETE"],
            allow_headers=["Content-Type", "Authorization", resolved.dashboard_identity_header],
            max_age=600,
        )

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > resolved.max_request_bytes:
                    response = JSONResponse(
                        {"detail": "Request body too large"}, status_code=413
                    )
                    _apply_headers(response, request.url.path, request.headers.get("host", ""))
                    return response
            except ValueError:
                response = JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
                _apply_headers(response, request.url.path, request.headers.get("host", ""))
                return response

        if request.url.path.startswith("/api/") and not request.url.path.startswith("/api/agent/"):
            limiter: SlidingWindowLimiter = request.app.state.dashboard_limiter
            allowed, retry = limiter.allow(
                f"dashboard:{request.client.host if request.client else ''}"
            )
            if not allowed:
                response = JSONResponse(
                    {"detail": "Dashboard rate limit exceeded"},
                    status_code=429,
                    headers={"Retry-After": str(retry)},
                )
                _apply_headers(response, request.url.path, request.headers.get("host", ""))
                return response

        response = await call_next(request)
        _apply_headers(response, request.url.path, request.headers.get("host", ""))
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception(request: Request, exc: Exception):
        logger.exception("Unhandled request error")
        response = JSONResponse({"detail": "Internal server error"}, status_code=500)
        _apply_headers(response, request.url.path, request.headers.get("host", ""))
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError):
        safe_errors = [
            {
                "loc": [str(part) for part in error.get("loc", ())],
                "msg": error.get("msg", "invalid value"),
                "type": error.get("type", "value_error"),
            }
            for error in exc.errors()
        ]
        response = JSONResponse({"detail": safe_errors}, status_code=422)
        _apply_headers(response, request.url.path, request.headers.get("host", ""))
        return response

    @app.get("/health", include_in_schema=False)
    async def health():
        return {
            "status": "alive",
            "version": APP_VERSION,
            "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    @app.get("/ready", include_in_schema=False)
    async def ready(request: Request):
        checks = {
            "database": False,
            "writer": False,
            "initialization": False,
        }
        try:
            await request.app.state.db.scalar("SELECT 1", default=1)
            checks["database"] = True
        except Exception:  # noqa: BLE001
            pass
        checks["writer"] = request.app.state.writer is not None
        checks["initialization"] = getattr(request.app.state, "started_at", None) is not None
        geoip = request.app.state.geoip.status.as_dict()
        ok = all(checks.values())
        return JSONResponse(
            {
                "status": "ready" if ok else "not_ready",
                "version": APP_VERSION,
                "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "checks": checks,
                "geoip": geoip,
                "degraded": not geoip.get("available", False),
            },
            status_code=200 if ok else 503,
        )

    @app.get("/api/version", include_in_schema=False)
    async def api_version():
        return {"version": APP_VERSION}

    app.include_router(dashboard.router)
    app.include_router(agents.router)
    app.include_router(ws.router)

    static_root = resolved.static_path

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa_fallback(full_path: str):
        if full_path == "api" or full_path.startswith("api/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        if full_path == "ws" or full_path.startswith("ws/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)

        candidate = _safe_static_path(static_root, full_path) if full_path else None
        if candidate is not None and candidate.is_file():
            return FileResponse(
                candidate,
                media_type=_mime_type(candidate),
                headers={"Cache-Control": _cache_policy(f"/{full_path}")},
            )
        if full_path and "." in Path(full_path).name:
            return JSONResponse({"detail": "Static asset not found"}, status_code=404)
        index = static_root / "index.html"
        if index.is_file():
            return FileResponse(
                index,
                media_type="text/html; charset=utf-8",
                headers={"Cache-Control": _NO_CACHE},
            )
        return JSONResponse(
            {"detail": "Frontend assets are not installed in this build"},
            status_code=404,
        )

    return app


def _apply_headers(response: Response, path: str, host: str = "") -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = _csp(host)
    content_type = response.headers.get("content-type", "")
    response.headers["Cache-Control"] = (
        _NO_CACHE
        if response.status_code >= 400 or content_type.startswith("text/html")
        else _cache_policy(path)
    )
    if path.startswith("/api/"):
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Robots-Tag"] = "noindex, nofollow"


async def _limiter_cleanup_loop(app: FastAPI) -> None:
    while True:
        await asyncio.sleep(60)
        for name in (
            "dashboard_limiter",
            "agent_ip_limiter",
            "enroll_limiter",
            "event_limiter",
            "heartbeat_limiter",
        ):
            limiter = getattr(app.state, name, None)
            if limiter is not None:
                limiter.cleanup()


async def _geoip_reload_loop(geoip: GeoIPService, interval: int) -> None:
    """Reload GeoIP databases when files change, without restarting the app."""
    last_signature = geoip.file_signature()
    while True:
        await asyncio.sleep(max(30, interval))
        try:
            signature = geoip.file_signature()
            if signature != last_signature:
                geoip.reload()
                last_signature = signature
                logger.info("GeoIP databases reloaded after file update")
        except Exception:  # noqa: BLE001
            logger.exception("GeoIP reload check failed")


app = create_app()
