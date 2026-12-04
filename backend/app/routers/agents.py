"""Authenticated agent enrollment, event ingestion and heartbeat APIs."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Request, status

from ..auth import (
    AgentIdentity,
    authenticate_agent,
    client_ip,
    hash_token,
    new_agent_token,
    token_prefix,
)
from ..database import now_ms
from ..models import AgentEventBatch, EnrollIn, EnrollOut, HeartbeatIn
from ..normalization import normalize_batch

router = APIRouter(prefix="/api/agent", tags=["agent"])


def _limit(request: Request, name: str, key: str):
    limiter = getattr(request.app.state, name)
    allowed, retry = limiter.allow(key)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry)},
        )


@router.post("/enroll", response_model=EnrollOut)
async def enroll(request: Request, payload: EnrollIn):
    _limit(request, "enroll_limiter", client_ip(request) or "unknown")
    db = request.app.state.db
    settings = request.app.state.settings
    agent_token = new_agent_token()
    server = await db.consume_enrollment_token(
        hash_token(payload.enrollment_token),
        {
            "id": uuid.uuid4().hex,
            "token_prefix": token_prefix(agent_token),
            "token_hash": hash_token(agent_token),
            "label": "agent enrollment",
        },
    )
    if server is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Enrollment token is invalid, expired or already used",
        )
    timestamp = now_ms()
    await db.execute(
        """
        UPDATE servers SET agent_version = COALESCE(?, agent_version),
          os = COALESCE(?, os), kernel = COALESCE(?, kernel),
          agent_status = 'connected', updated_at_ms = ?
        WHERE id = ?
        """,
        (
            payload.agent_version,
            payload.os,
            payload.kernel,
            timestamp,
            server["id"],
        ),
    )
    fields = {
        "server_id": server["id"],
        "server_name": server["name"],
        "agent_token": agent_token,
        "heartbeat_interval_seconds": settings.agent_heartbeat_interval_seconds,
        "event_batch_size": settings.max_batch_events,
        "server_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    return EnrollOut(**fields)


@router.post("/events")
async def ingest_events(
    request: Request,
    payload: AgentEventBatch,
    identity: AgentIdentity = Depends(authenticate_agent),
):
    settings = request.app.state.settings
    db = request.app.state.db
    _limit(request, "event_limiter", identity.credential_id)
    if len(payload.events) > settings.max_batch_events:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Batch exceeds {settings.max_batch_events} events",
        )
    server_row = await db.fetchone("SELECT * FROM servers WHERE id=?", (identity.server_id,))
    if server_row is None:
        raise HTTPException(status_code=401, detail="Agent server no longer exists")
    server = dict(server_row)
    rows, errors = normalize_batch(
        payload.events,
        server,
        request.app.state.geoip,
        settings.retention_days,
    )
    if not rows:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"message": "No valid events", "errors": errors[:10]},
        )
    try:
        result = await request.app.state.writer.submit(identity.server_id, rows)
    except OverflowError as exc:
        raise HTTPException(status_code=503, detail="Ingestion queue is full") from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail="Server is shutting down") from exc
    result["rejected"] = result.get("rejected", 0) + len(errors)
    result["errors"] = errors[:5]
    return result


@router.post("/heartbeat")
async def heartbeat(
    request: Request,
    payload: HeartbeatIn,
    identity: AgentIdentity = Depends(authenticate_agent),
):
    _limit(request, "heartbeat_limiter", identity.credential_id)
    db = request.app.state.db
    settings = request.app.state.settings
    existing = await db.fetchone("SELECT id FROM servers WHERE id=?", (identity.server_id,))
    if existing is None:
        raise HTTPException(status_code=401, detail="Agent server no longer exists")
    timestamp = now_ms()
    services = payload.services
    await db.execute(
        """
        UPDATE servers SET
          agent_version = COALESCE(?, agent_version),
          os = COALESCE(?, os),
          kernel = COALESCE(?, kernel),
          cpu_usage = ?, ram_usage = ?, disk_usage = ?, uptime_seconds = ?,
          last_heartbeat_ms = ?, updated_at_ms = ?,
          agent_status = 'connected',
          caddy_status = ?, firewall_status = ?,
          firewall_backend = ?, ssh_status = ?
        WHERE id = ?
        """,
        (
            payload.agent_version,
            payload.os,
            payload.kernel,
            payload.cpu_usage,
            payload.ram_usage,
            payload.disk_usage,
            payload.uptime_seconds,
            timestamp,
            timestamp,
            services.caddy,
            services.firewall,
            services.firewallBackend,
            services.sshMonitor,
            identity.server_id,
        ),
    )
    return {
        "ok": True,
        "server_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "heartbeat_interval_seconds": settings.agent_heartbeat_interval_seconds,
        "retention_days": settings.retention_days,
    }
