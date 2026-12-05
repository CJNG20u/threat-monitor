"""Authenticated agent enrollment, event ingestion and heartbeat APIs."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import ValidationError

from ..auth import (
    AgentIdentity,
    authenticate_agent,
    require_agent_peer,
    client_ip,
    hash_token,
    new_agent_token,
    token_prefix,
)
from ..database import now_ms
from ..models import (
    AgentEventBatchRaw,
    AgentEventIn,
    EnrollIn,
    EnrollOut,
    HeartbeatIn,
)
from ..normalization import normalize_event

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


@router.post("/enroll", response_model=EnrollOut, dependencies=[Depends(require_agent_peer)])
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
        "max_event_bytes": settings.max_event_bytes,
        "server_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    return EnrollOut(**fields)


@router.post("/events")
async def ingest_events(
    request: Request,
    payload: AgentEventBatchRaw,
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

    valid: List[Dict[str, Any]] = []
    results: List[Dict[str, Any]] = []
    for index, raw in enumerate(payload.events):
        if not isinstance(raw, dict):
            results.append(
                {"index": index, "event_id": None, "status": "rejected", "error": "event must be an object"}
            )
            continue
        raw_id = raw.get("event_id")
        event_id = str(raw_id)[:128] if isinstance(raw_id, str) and raw_id else None
        try:
            encoded = json.dumps(raw, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError):
            results.append(
                {"index": index, "event_id": event_id, "status": "rejected", "error": "event is not JSON-serializable"}
            )
            continue
        if len(encoded) > settings.max_event_bytes:
            results.append(
                {
                    "index": index,
                    "event_id": event_id,
                    "status": "rejected",
                    "error": f"event exceeds {settings.max_event_bytes} bytes",
                }
            )
            continue
        try:
            event = AgentEventIn.model_validate(raw)
        except ValidationError as exc:
            errors = exc.errors()
            message = str(errors[0].get("msg", "invalid event"))[:200] if errors else "invalid event"
            results.append(
                {"index": index, "event_id": event_id, "status": "rejected", "error": message}
            )
            continue
        try:
            row, _geo = normalize_event(
                event, server, request.app.state.geoip, settings.retention_days
            )
        except (ValueError, TypeError) as exc:
            results.append(
                {"index": index, "event_id": event_id, "status": "rejected", "error": str(exc)[:200]}
            )
            continue
        valid.append(
            {
                "index": index,
                "event_id": event_id or str(event.event_id or row["id"]),
                "row": row,
            }
        )

    if not valid:
        return {
            "accepted": 0,
            "duplicates": 0,
            "rejected": len(results),
            "results": sorted(results, key=lambda item: item["index"]),
            "server_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    try:
        write_result = await request.app.state.writer.submit(
            identity.server_id, [item["row"] for item in valid]
        )
    except OverflowError as exc:
        raise HTTPException(status_code=503, detail="Ingestion queue is full") from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail="Server is shutting down") from exc

    accepted_ids = set(write_result.get("accepted_ids", []))
    duplicate_ids = set(write_result.get("duplicate_ids", []))
    for item in valid:
        row_id = str(item["row"]["id"])
        if row_id in accepted_ids:
            event_status = "accepted"
            error = None
        elif row_id in duplicate_ids:
            event_status = "duplicate"
            error = None
        else:
            event_status = "rejected"
            error = "event was not stored"
        results.append(
            {
                "index": item["index"],
                "event_id": item["event_id"],
                "status": event_status,
                "error": error,
            }
        )
    accepted = sum(1 for item in results if item["status"] == "accepted")
    duplicates = sum(1 for item in results if item["status"] == "duplicate")
    rejected = sum(1 for item in results if item["status"] == "rejected")
    return {
        "accepted": accepted,
        "duplicates": duplicates,
        "rejected": rejected,
        "results": sorted(results, key=lambda item: item["index"]),
        "server_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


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
    collector_status = {
        name: {
            "configured": collector.configured,
            "active": collector.active,
            "detail": collector.detail,
            "lastEventAt": (
                collector.last_event_at.isoformat().replace("+00:00", "Z")
                if collector.last_event_at is not None
                else None
            ),
            "mtlsSuccessMonitoring": collector.mtls_success_monitoring,
            "mtlsMissingMonitoring": collector.mtls_missing_monitoring,
            "mtlsRejectionMonitoring": collector.mtls_rejection_monitoring,
        }
        for name, collector in payload.collectors.items()
    }
    last_delivery = (
        int(payload.last_delivery_at.timestamp() * 1000)
        if payload.last_delivery_at is not None
        else None
    )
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
          firewall_backend = ?, ssh_status = ?,
          queue_depth = ?, dropped_events = ?, rejected_events = ?,
          delivery_failures = ?,
          last_delivery_ms = COALESCE(?, last_delivery_ms),
          collector_status = ?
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
            payload.queue_depth,
            payload.dropped_events,
            payload.rejected_events,
            payload.delivery_failures,
            last_delivery,
            json.dumps(collector_status, separators=(",", ":")),
            identity.server_id,
        ),
    )
    return {
        "ok": True,
        "server_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "heartbeat_interval_seconds": settings.agent_heartbeat_interval_seconds,
        "retention_days": settings.retention_days,
        "max_batch_events": settings.max_batch_events,
        "max_event_bytes": settings.max_event_bytes,
    }
