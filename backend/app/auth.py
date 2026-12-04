"""Authentication, credential handling, origin validation and rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional, Set, Tuple
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, WebSocket, status

from .config import Settings
from .database import Database, now_ms


@dataclass(frozen=True)
class DashboardIdentity:
    principal: str
    mode: str


@dataclass(frozen=True)
class AgentIdentity:
    server_id: str
    credential_id: str


def client_ip(request: Request | WebSocket) -> str:
    client = request.client
    return client.host if client else ""


def _networks(cidrs) -> list:
    result = []
    for cidr in cidrs:
        try:
            result.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return result


def is_trusted_proxy(ip: str, nets) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in net for net in nets)


def _bearer(request: Request | WebSocket) -> Optional[str]:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return None


async def require_dashboard(request: Request) -> DashboardIdentity:
    settings: Settings = request.app.state.settings
    mode = settings.dashboard_auth_mode
    if mode == "disabled":
        # Refused at startup in production; only reachable in dev/test.
        return DashboardIdentity(principal="local-dev", mode="disabled")
    if mode == "token":
        provided = _bearer(request)
        if not provided or not hmac.compare_digest(provided, settings.dashboard_api_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Dashboard authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return DashboardIdentity(principal="api-token", mode="token")

    # trusted_proxy: fail closed unless the connection comes from an
    # explicitly configured proxy network and carries the identity header.
    nets = getattr(request.app.state, "trusted_proxy_networks", [])
    remote = client_ip(request)
    if not is_trusted_proxy(remote, nets):
        raise HTTPException(status_code=403, detail="Untrusted proxy connection")
    if settings.dashboard_proxy_secret:
        provided = request.headers.get("x-xlab-proxy-secret", "")
        if not hmac.compare_digest(provided, settings.dashboard_proxy_secret):
            raise HTTPException(status_code=403, detail="Invalid proxy authentication")
    principal = request.headers.get(settings.dashboard_identity_header, "").strip()
    if not principal:
        raise HTTPException(status_code=401, detail="Missing authenticated proxy identity")
    return DashboardIdentity(principal=principal[:256], mode="trusted_proxy")


async def require_dashboard_write(request: Request) -> DashboardIdentity:
    identity = await require_dashboard(request)
    # CSRF hardening for cookie/mTLS-forwarded browser sessions: mutating
    # requests must be JSON and, when an Origin is supplied by a browser,
    # it must match the request host or an explicitly allowed origin.
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
        has_body = request.headers.get("content-length", "0") not in ("", "0")
        if request.method != "DELETE" and has_body and content_type != "application/json":
            raise HTTPException(status_code=415, detail="Content-Type must be application/json")
        origin = request.headers.get("origin")
        if origin:
            settings: Settings = request.app.state.settings
            allowed = set(settings.allowed_origins)
            host = request.headers.get("host", "")
            origin_host = urlsplit(origin).netloc
            if origin not in allowed and origin_host != host:
                raise HTTPException(status_code=403, detail="Cross-origin administrative request rejected")
    return identity


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_prefix(token: str) -> str:
    return token[:16]


def new_agent_token() -> str:
    return "xlab_agent_" + secrets.token_urlsafe(32)


def new_enrollment_token() -> str:
    return "xlab_enroll_" + secrets.token_urlsafe(32)


async def authenticate_agent(request: Request) -> AgentIdentity:
    token = _bearer(request)
    if not token or not token.startswith("xlab_agent_"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Agent credential required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    db: Database = request.app.state.db
    digest = hash_token(token)
    row = await db.fetchone(
        "SELECT id, server_id, revoked_at_ms, expires_at_ms FROM agent_credentials "
        "WHERE token_hash = ? AND kind = 'agent'",
        (digest,),
    )
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid agent credential")
    if row["revoked_at_ms"] is not None:
        raise HTTPException(status_code=401, detail="Agent credential revoked")
    if row["expires_at_ms"] is not None and row["expires_at_ms"] < now_ms():
        raise HTTPException(status_code=401, detail="Agent credential expired")
    server = await db.fetchone("SELECT id FROM servers WHERE id = ?", (row["server_id"],))
    if server is None:
        raise HTTPException(status_code=401, detail="Agent server no longer exists")
    await db.execute(
        "UPDATE agent_credentials SET last_used_at_ms = ? WHERE id = ?",
        (now_ms(), row["id"]),
    )
    return AgentIdentity(server_id=row["server_id"], credential_id=row["id"])


def validate_ws_origin(ws: WebSocket, settings: Settings) -> bool:
    origin = ws.headers.get("origin")
    if not origin:
        # Non-browser clients must still pass dashboard auth. Browser
        # handshakes always include Origin, so rejecting is fail-closed for
        # browser-originated CSWSH attempts.
        return False
    if origin in settings.ws_allowed_origins:
        return True
    host = ws.headers.get("host", "")
    origin_host = urlsplit(origin).netloc
    return bool(host and origin_host == host)


class SlidingWindowLimiter:
    """Small in-process limiter for single-worker Uvicorn deployments."""

    def __init__(self, limit: int, window_seconds: int = 60) -> None:
        self.limit = max(1, limit)
        self.window = window_seconds
        self._events: Dict[str, Deque[float]] = {}

    def allow(self, key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        bucket = self._events.setdefault(key, deque())
        while bucket and bucket[0] <= now - self.window:
            bucket.popleft()
        if len(bucket) >= self.limit:
            retry = max(1, int(self.window - (now - bucket[0])) + 1)
            return False, retry
        bucket.append(now)
        # Opportunistic cleanup to keep memory bounded.
        if len(self._events) > 4096:
            for stale_key in [k for k, v in self._events.items() if not v]:
                self._events.pop(stale_key, None)
        return True, 0
