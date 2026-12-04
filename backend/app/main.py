"""FastAPI application for xLab Threat Monitor."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .auth import SlidingWindowLimiter, _networks
from .config import APP_VERSION, Settings
from .database import Database
from .event_writer import EventWriter
from .geoip import GeoIPService
from .logging_config import configure_logging
from .realtime import RealtimeHub
from .retention import RetentionManager
from .routers import agents, dashboard, ws

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or Settings.from_env()
    configure_logging(resolved.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = resolved
        app.state.trusted_proxy_networks = _networks(resolved.trusted_proxy_cidrs)
        app.state.enroll_limiter = SlidingWindowLimiter(resolved.enrollment_requests_per_minute)
        app.state.event_limiter = SlidingWindowLimiter(resolved.event_requests_per_minute * 10)
        app.state.heartbeat_limiter = SlidingWindowLimiter(resolved.heartbeat_requests_per_minute * 4)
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
        if resolved.dashboard_auth_mode == "trusted_proxy" and resolved.dashboard_proxy_secret in {
            "",
            "xlab-change-this-proxy-secret",
            "replace-with-a-long-random-secret",
            "change-me",
        }:
            logger.warning(
                "DASHBOARD_PROXY_SECRET is unset or uses a documented placeholder; "
                "set a long random value before exposing the dashboard"
            )
        logger.info(
            "xLab Threat Monitor backend started version=%s auth_mode=%s",
            APP_VERSION,
            resolved.dashboard_auth_mode,
        )
        try:
            yield
        finally:
            await retention.stop()
            await writer.stop()
            await hub.close_all()
            geoip.close()
            await db.close()
            logger.info("xLab Threat Monitor backend stopped")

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
            allow_credentials=True,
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
                    return JSONResponse(
                        {"detail": "Request body too large"}, status_code=413
                    )
            except ValueError:
                return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError):
        # Never echo submitted values (which could include enrollment tokens).
        safe_errors = [
            {
                "loc": [str(part) for part in error.get("loc", ())],
                "msg": error.get("msg", "invalid value"),
                "type": error.get("type", "value_error"),
            }
            for error in exc.errors()
        ]
        return JSONResponse({"detail": safe_errors}, status_code=422)

    @app.get("/health", include_in_schema=False)
    async def health(request: Request):
        try:
            await request.app.state.db.scalar("SELECT 1", default=1)
            database_ok = True
        except Exception:  # noqa: BLE001
            database_ok = False
        return {
            "status": "ok" if database_ok else "degraded",
            "version": APP_VERSION,
            "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "database": database_ok,
            "geoip": request.app.state.geoip.status.as_dict(),
            "ingestion_queue": request.app.state.writer.depth,
        }

    app.include_router(dashboard.router)
    app.include_router(agents.router)
    app.include_router(ws.router)
    return app


app = create_app()
