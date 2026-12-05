"""Dashboard read APIs and administrative server management."""

from __future__ import annotations

import ipaddress
import re
import secrets
import shutil
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from .. import analytics
from ..auth import (
    DashboardIdentity,
    hash_token,
    new_enrollment_token,
    require_dashboard,
    require_dashboard_write,
    token_prefix,
)
from ..database import Database, now_ms
from ..models import ServerCreate, SettingsUpdate, safe_settings_payload
from ..ranges import parse_window
from ..serializers import iso_from_ms, server_to_api

router = APIRouter(prefix="/api", tags=["dashboard"])


def _settings(request: Request):
    return request.app.state.settings


def _db(request: Request) -> Database:
    return request.app.state.db


def _window(range_: Optional[str], start: Optional[str], end: Optional[str]):
    return parse_window(range_, start, end)


@router.get("/overview", dependencies=[Depends(require_dashboard)])
async def get_overview(
    request: Request,
    server_id: str = Query("all"),
    range_: Optional[str] = Query("24h", alias="range"),
    start: Optional[str] = None,
    end: Optional[str] = None,
):
    window = _window(range_, start, end)
    return await analytics.overview(_db(request), _settings(request), server_id, window)


@router.get("/events", dependencies=[Depends(require_dashboard)])
async def get_events(
    request: Request,
    server_id: str = Query("all"),
    range_: Optional[str] = Query("24h", alias="range"),
    start: Optional[str] = None,
    end: Optional[str] = None,
    limit: int = Query(200, ge=1, le=1000),
):
    window = _window(range_, start, end)
    return await analytics.list_events(_db(request), server_id, window, limit)


@router.get("/events/live", dependencies=[Depends(require_dashboard)])
async def get_live_events(
    request: Request,
    server_id: str = Query("all"),
    limit: int = Query(40, ge=1, le=200),
):
    return await analytics.live_events(_db(request), server_id, limit)


@router.get("/analytics/countries", dependencies=[Depends(require_dashboard)])
async def get_country_analytics(
    request: Request,
    server_id: str = Query("all"),
    range_: Optional[str] = Query("24h", alias="range"),
    start: Optional[str] = None,
    end: Optional[str] = None,
):
    window = _window(range_, start, end)
    result = await analytics.overview(_db(request), _settings(request), server_id, window)
    return result["topCountries"]


@router.get("/analytics/ports", dependencies=[Depends(require_dashboard)])
async def get_port_analytics(
    request: Request,
    server_id: str = Query("all"),
    range_: Optional[str] = Query("24h", alias="range"),
    start: Optional[str] = None,
    end: Optional[str] = None,
):
    window = _window(range_, start, end)
    result = await analytics.overview(_db(request), _settings(request), server_id, window)
    return result["topPorts"]


@router.get("/analytics/traffic", dependencies=[Depends(require_dashboard)])
async def get_traffic_analytics(
    request: Request,
    server_id: str = Query("all"),
    range_: Optional[str] = Query("24h", alias="range"),
    start: Optional[str] = None,
    end: Optional[str] = None,
):
    window = _window(range_, start, end)
    result = await analytics.overview(_db(request), _settings(request), server_id, window)
    return result["trafficSeries"]


@router.get("/analytics/caddy", dependencies=[Depends(require_dashboard)])
async def get_caddy_analytics(
    request: Request,
    server_id: str = Query("all"),
    range_: Optional[str] = Query("24h", alias="range"),
    start: Optional[str] = None,
    end: Optional[str] = None,
    domain: str = Query("all"),
):
    window = _window(range_, start, end)
    return await analytics.caddy_analytics(
        _db(request),
        server_id,
        window,
        domain,
        _settings(request).heartbeat_online_seconds,
    )


@router.get("/analytics/firewall", dependencies=[Depends(require_dashboard)])
async def get_firewall_analytics(
    request: Request,
    server_id: str = Query("all"),
    range_: Optional[str] = Query("24h", alias="range"),
    start: Optional[str] = None,
    end: Optional[str] = None,
):
    window = _window(range_, start, end)
    return await analytics.firewall_analytics(
        _db(request), _settings(request), server_id, window
    )


@router.get("/analytics/ssh", dependencies=[Depends(require_dashboard)])
async def get_ssh_analytics(
    request: Request,
    server_id: str = Query("all"),
    range_: Optional[str] = Query("24h", alias="range"),
    start: Optional[str] = None,
    end: Optional[str] = None,
):
    window = _window(range_, start, end)
    return await analytics.ssh_analytics(
        _db(request), _settings(request), server_id, window
    )


@router.get("/ip/{address}", dependencies=[Depends(require_dashboard)])
async def get_ip_intelligence(request: Request, address: str):
    try:
        ipaddress.ip_address(address)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid IP address") from exc
    return await analytics.ip_intelligence(
        _db(request), request.app.state.geoip, _settings(request), address
    )


@router.get("/servers", dependencies=[Depends(require_dashboard)])
async def get_servers(request: Request):
    return await analytics.list_servers(_db(request), _settings(request))


@router.get("/servers/{server_id}", dependencies=[Depends(require_dashboard)])
async def get_server(request: Request, server_id: str):
    server = await analytics.get_server(_db(request), _settings(request), server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")
    return server


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug[:40] or "vps"


async def _issue_enrollment(
    request: Request, server_id: str, label: str
) -> Dict[str, Any]:
    settings = _settings(request)
    db = _db(request)
    token = new_enrollment_token()
    expires_at = datetime.now(timezone.utc) + timedelta(hours=settings.enrollment_ttl_hours)
    created = await db.create_enrollment(
        server_id,
        {
            "id": uuid.uuid4().hex,
            "token_prefix": token_prefix(token),
            "token_hash": hash_token(token),
            "label": label,
            "expires_at_ms": int(expires_at.timestamp() * 1000),
        },
    )
    if not created:
        raise HTTPException(status_code=404, detail="Server not found")
    return {
        "token": token,
        "tokenPrefix": token_prefix(token),
        "expiresAt": expires_at.isoformat().replace("+00:00", "Z"),
        "serverId": server_id,
    }


def _install_hint(base_url: str, token: str) -> str:
    # Never embed the credential in a command line or process listing. The
    # operator pastes the one-time token into the environment variable.
    insecure = " --allow-insecure-http" if base_url.startswith("http://") else ""
    return (
        f"XLAB_ENROLLMENT_TOKEN='<one-time-token>' sudo -E ./agent/install.sh "
        f"--server {base_url} --enable-caddy --enable-firewall --enable-ssh{insecure}"
    )


def _public_base(request: Request) -> str:
    settings = _settings(request)
    if settings.agent_public_url:
        return settings.agent_public_url
    configured = settings.public_url
    if configured:
        return configured
    host = request.headers.get("host") or request.url.netloc
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    proto = proto.split(",")[0].strip() or "https"
    return f"{proto}://{host}".rstrip("/")


@router.post("/servers", dependencies=[Depends(require_dashboard_write)], status_code=201)
async def create_server(request: Request, payload: ServerCreate):
    db = _db(request)
    settings = _settings(request)
    server_id = f"vps-{_slug(payload.name)}-{secrets.token_hex(3)}"
    timestamp = now_ms()
    await db.execute(
        """
        INSERT INTO servers (
          id, name, hostname, ip_address, country_code, country_name, city,
          latitude, longitude, firewall_backend, enable_caddy, enable_ssh,
          mtls_enabled, agent_status, caddy_status, firewall_status, ssh_status,
          created_at_ms, updated_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'disconnected',
                  'inactive', 'inactive', 'inactive', ?, ?)
        """,
        (
            server_id, payload.name, payload.hostname, payload.ipAddress,
            payload.countryCode, payload.countryName, payload.city, payload.latitude,
            payload.longitude, payload.firewallBackend, int(payload.enableCaddy),
            int(payload.enableSshMonitor), int(payload.mtlsEnabled), timestamp, timestamp,
        ),
    )
    enrollment = await _issue_enrollment(request, server_id, "initial enrollment")
    enrollment["installCommand"] = _install_hint(_public_base(request), enrollment["token"])
    row = await db.fetchone("SELECT * FROM servers WHERE id=?", (server_id,))
    request.app.state.hub.set_server(row)
    response = server_to_api(row, settings)
    response["enrollment"] = enrollment
    return response


@router.delete(
    "/servers/{server_id}",
    dependencies=[Depends(require_dashboard_write)],
    status_code=204,
)
async def delete_server(request: Request, server_id: str):
    db = _db(request)
    existing = await db.fetchone("SELECT id FROM servers WHERE id=?", (server_id,))
    if existing is None:
        raise HTTPException(status_code=404, detail="Server not found")
    await db.execute("DELETE FROM servers WHERE id=?", (server_id,))
    request.app.state.hub.remove_server(server_id)
    return Response(status_code=204)


@router.post(
    "/servers/{server_id}/enrollment",
    dependencies=[Depends(require_dashboard_write)],
)
async def create_enrollment(request: Request, server_id: str):
    enrollment = await _issue_enrollment(request, server_id, "additional enrollment")
    enrollment["installCommand"] = _install_hint(_public_base(request), enrollment["token"])
    return enrollment


@router.post(
    "/servers/{server_id}/rotate-credential",
    dependencies=[Depends(require_dashboard_write)],
)
async def rotate_credential(request: Request, server_id: str):
    db = _db(request)
    existing = await db.fetchone("SELECT id FROM servers WHERE id=?", (server_id,))
    if existing is None:
        raise HTTPException(status_code=404, detail="Server not found")
    await db.execute(
        "UPDATE agent_credentials SET revoked_at_ms=? "
        "WHERE server_id=? AND kind IN ('agent','enrollment') AND revoked_at_ms IS NULL",
        (now_ms(), server_id),
    )
    enrollment = await _issue_enrollment(request, server_id, "credential rotation")
    enrollment["installCommand"] = _install_hint(_public_base(request), enrollment["token"])
    return enrollment


@router.post(
    "/servers/{server_id}/revoke-credential",
    dependencies=[Depends(require_dashboard_write)],
)
async def revoke_credential(request: Request, server_id: str):
    db = _db(request)
    existing = await db.fetchone("SELECT id FROM servers WHERE id=?", (server_id,))
    if existing is None:
        raise HTTPException(status_code=404, detail="Server not found")
    count = await db.execute(
        "UPDATE agent_credentials SET revoked_at_ms=? "
        "WHERE server_id=? AND kind IN ('agent','enrollment') AND revoked_at_ms IS NULL",
        (now_ms(), server_id),
    )
    return {"revoked": max(0, count)}


@router.get("/system/status", dependencies=[Depends(require_dashboard)])
async def get_system_status(request: Request):
    db = _db(request)
    settings = _settings(request)
    max_bytes = settings.database_max_mb * 1024 * 1024
    db_bytes = await db.database_size_bytes()
    event_count = int(await db.scalar("SELECT COUNT(*) FROM events") or 0)
    oldest = await db.scalar("SELECT MIN(ts_ms) FROM events")
    latest = await db.scalar("SELECT MAX(ts_ms) FROM events")
    last_cleanup = await db.get_setting("last_cleanup_ms", None)
    last_cleanup_result = await db.get_setting("last_cleanup_result", None)
    try:
        disk = shutil.disk_usage(str(settings.data_dir))
        free_bytes = int(disk.free)
        data_bytes = int(disk.used)
    except OSError:
        free_bytes = None
        data_bytes = None
    warnings = []
    if db_bytes > max_bytes:
        warnings.append("database storage limit exceeded; oldest events are being removed")
    elif db_bytes > int(max_bytes * 0.8):
        warnings.append("database storage is above 80% of the configured limit")
    if free_bytes is not None and free_bytes < 1024 * 1024 * 1024:
        warnings.append("less than 1 GB free space on the data volume")
    if not request.app.state.geoip.status.available:
        warnings.append("GeoIP databases are unavailable; geolocation is disabled")
    return {
        "databaseSizeBytes": db_bytes,
        "eventCount": event_count,
        "oldestEvent": iso_from_ms(oldest),
        "latestEvent": iso_from_ms(latest),
        "storageLimitBytes": max_bytes,
        "storageUsedBytes": data_bytes,
        "availableStorageBytes": free_bytes,
        "retentionDays": int(
            await db.get_setting("retention_days", settings.retention_days)
        ),
        "lastCleanup": iso_from_ms(int(last_cleanup)) if last_cleanup else "",
        "lastCleanupResult": last_cleanup_result or {},
        "geoip": request.app.state.geoip.status.as_dict(),
        "warnings": warnings,
    }


def _default_settings(request: Request) -> Dict[str, Any]:
    settings = _settings(request)
    return {
        "apiBaseUrl": "",
        "wsBaseUrl": "",
        "demoMode": False,
        "refreshIntervalSec": 15,
        "mapAnimationSpeed": 1,
        "dataRetentionDays": settings.retention_days
        if settings.retention_days in (7, 30, 90, 180) else 30,
        "timezone": "UTC",
        "notifications": {
            "bruteForceAlerts": True,
            "mtlsRejections": True,
            "serverOffline": True,
            "portScanBursts": False,
        },
        "geoIpProvider": "MaxMind GeoLite2 (Local)",
        "ipReputationProvider": "None (Disabled)",
        "theme": "dark",
        "privacyMode": False,
    }


@router.post(
    "/system/maintenance",
    dependencies=[Depends(require_dashboard_write)],
)
async def run_maintenance(request: Request):
    """Run one bounded retention/checkpoint pass without waiting for the timer."""
    result = await request.app.state.retention.run_once()
    return {"ok": True, "result": result}


@router.get("/settings", dependencies=[Depends(require_dashboard)])
async def get_settings(request: Request):
    defaults = _default_settings(request)
    stored = await _db(request).get_setting("app_settings", {})
    if isinstance(stored, dict):
        defaults.update({k: v for k, v in stored.items() if k in defaults})
    defaults["demoMode"] = False
    defaults["ipReputationProvider"] = "None (Disabled)"
    defaults["geoIpProvider"] = "MaxMind GeoLite2 (Local)"
    return defaults


@router.put("/settings", dependencies=[Depends(require_dashboard_write)])
async def put_settings(request: Request, payload: SettingsUpdate):
    db = _db(request)
    safe = safe_settings_payload(payload)
    await db.set_setting("app_settings", safe)
    await db.set_setting("retention_days", int(safe["dataRetentionDays"]))
    return safe
