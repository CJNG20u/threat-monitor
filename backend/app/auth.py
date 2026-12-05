"""Authentication, credential handling, origin validation and rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import time
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Deque, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, Response, WebSocket, status

from .config import Settings
from .database import Database, now_ms

_CONTROL_CHARS = set(range(0, 32)) | set(range(127, 160))


SESSION_COOKIE = "xlab_session"
CSRF_HEADER = "x-csrf-token"
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_LEN = 32


@dataclass(frozen=True)
class DashboardIdentity:
    principal: str
    mode: str
    session_id: Optional[str] = None
    csrf_token: Optional[str] = None


@dataclass(frozen=True)
class AgentIdentity:
    server_id: str
    credential_id: str


def client_ip(request: Request | WebSocket) -> str:
    client = request.client
    return client.host if client else ""


def _networks(cidrs: List[str]) -> list:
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
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return any(address in net for net in nets)


def _bearer(request: Request | WebSocket) -> Optional[str]:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return None


def _single_header(request: Request | WebSocket, name: str) -> str:
    values = request.headers.getlist(name) if hasattr(request.headers, "getlist") else []
    if not values:
        values = [request.headers.get(name, "")]
    values = [value for value in values if value != ""]
    if len(values) > 1:
        raise HTTPException(status_code=400, detail="Duplicate authentication headers rejected")
    return values[0] if values else ""


def _valid_identity(value: str) -> bool:
    if not value or len(value) > 256:
        return False
    if any(ord(char) in _CONTROL_CHARS for char in value):
        return False
    return "\r" not in value and "\n" not in value


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def hash_password(password: str) -> str:
    """Hash an administrator password with scrypt and a per-password salt."""
    if not password or len(password) > 256:
        raise ValueError("password length is invalid")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_LEN,
    )
    return (
        f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}$"
        f"{_b64(salt)}${_b64(derived)}"
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, n_raw, r_raw, p_raw, salt_raw, digest_raw = encoded.split("$", 5)
        if algorithm != "scrypt":
            return False
        n, r, p = int(n_raw), int(r_raw), int(p_raw)
        if (n, r, p) != (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P):
            # Accept the encoded parameters, but bound them to avoid a hostile
            # database row causing excessive CPU use.
            if n < 2**12 or n > 2**18 or r < 1 or r > 32 or p < 1 or p > 8:
                return False
        salt = _unb64(salt_raw)
        expected = _unb64(digest_raw)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except (ValueError, TypeError, OverflowError):
        return False


# A constant dummy hash keeps unknown-user login attempts close to the same
# computational cost as valid-user attempts.
_DUMMY_PASSWORD_HASH = hash_password("xlab-invalid-login-placeholder")


def valid_username(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9._@-]{3,64}", value or ""))


def validate_password_strength(password: str, username: str = "") -> Optional[str]:
    if len(password) < 12:
        return "Password must be at least 12 characters"
    if len(password) > 256:
        return "Password is too long"
    if username and username.lower() in password.lower():
        return "Password must not contain the username"
    if password.strip().lower() in {"password", "password123", "changeme", "admin"}:
        return "Password is too predictable"
    return None


async def create_dashboard_session(
    db: Database,
    user_id: str,
    ttl_hours: int,
    ip: str = "",
    user_agent: str = "",
) -> Dict[str, Any]:
    """Create an opaque server-side session; only its hash is persisted."""
    now = now_ms()
    token = secrets.token_urlsafe(48)
    csrf = secrets.token_urlsafe(32)
    session_id = uuid.uuid4().hex
    expires = now + max(1, int(ttl_hours)) * 3600 * 1000
    await db.execute(
        "INSERT INTO dashboard_sessions "
        "(id, token_hash, user_id, csrf_token, created_at_ms, expires_at_ms, "
        "last_seen_ms, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            session_id,
            hash_token(token),
            user_id,
            csrf,
            now,
            expires,
            now,
            ip[:128],
            user_agent[:512],
        ),
    )
    # Bound the number of live sessions per administrator.
    await db.execute(
        "UPDATE dashboard_sessions SET revoked_at_ms=? "
        "WHERE user_id=? AND revoked_at_ms IS NULL AND id NOT IN "
        "(SELECT id FROM dashboard_sessions WHERE user_id=? AND revoked_at_ms IS NULL "
        "ORDER BY created_at_ms DESC LIMIT 10)",
        (now, user_id, user_id),
    )
    return {"token": token, "csrf_token": csrf, "session_id": session_id, "expires_ms": expires}


def set_session_cookie(response: Response, token: str, settings: Settings) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=max(1, int(settings.session_ttl_hours)) * 3600,
        httponly=True,
        secure=settings.secure_cookie,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        SESSION_COOKIE,
        path="/",
        httponly=True,
        secure=settings.secure_cookie,
        samesite="lax",
    )


async def _local_identity(request: Request) -> Optional[DashboardIdentity]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    db: Database = request.app.state.db
    row = await db.fetchone(
        "SELECT s.id AS session_id, s.csrf_token, s.expires_at_ms, s.revoked_at_ms, "
        "s.last_seen_ms, u.id AS user_id, u.username, u.role, u.disabled "
        "FROM dashboard_sessions s JOIN dashboard_users u ON u.id = s.user_id "
        "WHERE s.token_hash = ?",
        (hash_token(token),),
    )
    if row is None:
        return None
    current = now_ms()
    settings = request.app.state.settings
    idle_ms = max(5, int(settings.session_idle_minutes)) * 60 * 1000
    if (
        row["revoked_at_ms"] is not None
        or int(row["expires_at_ms"] or 0) <= current
        or current - int(row["last_seen_ms"] or 0) > idle_ms
        or bool(row["disabled"])
    ):
        return None
    # Refresh last_seen at most once per minute.
    if current - int(row["last_seen_ms"] or 0) >= 60_000:
        await db.execute(
            "UPDATE dashboard_sessions SET last_seen_ms=? WHERE id=?",
            (current, row["session_id"]),
        )
    return DashboardIdentity(
        principal=str(row["username"]),
        mode="local",
        session_id=str(row["session_id"]),
        csrf_token=str(row["csrf_token"]),
    )


async def require_dashboard(request: Request) -> DashboardIdentity:
    settings: Settings = request.app.state.settings
    mode = settings.dashboard_auth_mode
    if mode == "disabled":
        if settings.environment.lower() != "test":
            raise HTTPException(status_code=503, detail="Dashboard authentication is disabled")
        return DashboardIdentity(principal="local-test", mode="disabled")
    if mode == "token":
        provided = _bearer(request)
        if not provided or not hmac.compare_digest(provided, settings.dashboard_api_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Dashboard authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return DashboardIdentity(principal="api-token", mode="token")

    if mode == "local":
        # Optional automation token remains usable alongside local sessions.
        provided = _bearer(request)
        if provided:
            if settings.dashboard_api_token and hmac.compare_digest(
                provided, settings.dashboard_api_token
            ):
                return DashboardIdentity(principal="api-token", mode="token")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Dashboard authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        identity = await _local_identity(request)
        if identity is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Dashboard authentication required",
            )
        return identity

    # Trusted proxy mode. The actual TCP peer must be one of the explicitly
    # configured Caddy addresses. Forwarded client IP headers are never used
    # for this decision.
    nets = getattr(request.app.state, "trusted_proxy_networks", [])
    remote = client_ip(request)
    if not is_trusted_proxy(remote, nets):
        raise HTTPException(status_code=403, detail="Untrusted proxy connection")
    provided_secret = _single_header(request, "x-xlab-proxy-secret")
    if not provided_secret or not hmac.compare_digest(
        provided_secret, settings.dashboard_proxy_secret
    ):
        raise HTTPException(status_code=403, detail="Invalid proxy authentication")
    principal = _single_header(request, settings.dashboard_identity_header).strip()
    if not _valid_identity(principal):
        raise HTTPException(status_code=401, detail="Missing or invalid proxy identity")
    return DashboardIdentity(principal=principal, mode="trusted_proxy")


async def require_dashboard_write(request: Request) -> DashboardIdentity:
    identity = await require_dashboard(request)
    # CSRF hardening for cookie/mTLS-forwarded browser sessions: mutating
    # requests must be JSON and, when an Origin is supplied by a browser,
    # it must match the request host or an explicitly allowed origin.
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if identity.mode == "local":
            provided = _single_header(request, CSRF_HEADER)
            if (
                not identity.csrf_token
                or not provided
                or not hmac.compare_digest(provided, identity.csrf_token)
            ):
                raise HTTPException(status_code=403, detail="Invalid CSRF token")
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
                raise HTTPException(
                    status_code=403, detail="Cross-origin administrative request rejected"
                )
    return identity


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_prefix(token: str) -> str:
    return token[:16]


def new_agent_token() -> str:
    return "xlab_agent_" + secrets.token_urlsafe(48)


def new_enrollment_token() -> str:
    return "xlab_enroll_" + secrets.token_urlsafe(48)


async def require_agent_peer(request: Request) -> None:
    settings: Settings = request.app.state.settings
    if not settings.agent_api_enabled:
        raise HTTPException(status_code=404, detail="Not found")
    agent_nets = getattr(request.app.state, "agent_allowed_networks", [])
    remote = client_ip(request)
    if not is_trusted_proxy(remote, agent_nets):
        raise HTTPException(
            status_code=403, detail="Agent ingestion is restricted to private peers"
        )
    limiter = request.app.state.agent_ip_limiter
    allowed, retry = limiter.allow(f"agent-ip:{remote}")
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Agent rate limit exceeded",
            headers={"Retry-After": str(retry)},
        )


async def authenticate_agent(request: Request) -> AgentIdentity:
    await require_agent_peer(request)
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
        "SELECT id, server_id, revoked_at_ms, expires_at_ms, last_used_at_ms "
        "FROM agent_credentials WHERE token_hash = ? AND kind = 'agent'",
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
    # Do not perform a write for every authenticated request.
    last_used = row["last_used_at_ms"] or 0
    current = now_ms()
    if current - int(last_used) >= 60_000:
        await db.execute(
            "UPDATE agent_credentials SET last_used_at_ms = ? WHERE id = ?",
            (current, row["id"]),
        )
    return AgentIdentity(server_id=row["server_id"], credential_id=row["id"])


def validate_ws_origin(ws: WebSocket, settings: Settings) -> bool:
    origin = ws.headers.get("origin")
    if not origin:
        return False
    if origin in settings.ws_allowed_origins:
        return True
    try:
        parsed = urlsplit(origin)
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False
    host = ws.headers.get("host", "")
    return bool(host and parsed.netloc.lower() == host.lower())


class SlidingWindowLimiter:
    """Bounded in-process limiter for single-worker Uvicorn deployments.

    Buckets expire after a window of inactivity and the number of tracked
    identities is bounded, so unauthenticated traffic cannot cause unbounded
    memory growth.
    """

    def __init__(self, limit: int, window_seconds: int = 60, max_keys: int = 10000) -> None:
        self.limit = max(1, limit)
        self.window = max(1, window_seconds)
        self.max_keys = max(100, max_keys)
        self._buckets: "OrderedDict[str, Deque[float]]" = OrderedDict()
        self._last_cleanup = time.monotonic()

    def _cleanup(self, now: float) -> None:
        stale = []
        for key, bucket in self._buckets.items():
            while bucket and bucket[0] <= now - self.window:
                bucket.popleft()
            if not bucket or bucket[-1] <= now - self.window:
                stale.append(key)
        for key in stale:
            self._buckets.pop(key, None)
        self._last_cleanup = now

    def cleanup(self) -> None:
        self._cleanup(time.monotonic())

    def allow(self, key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        if now - self._last_cleanup >= self.window:
            self._cleanup(now)
        bucket = self._buckets.get(key)
        if bucket is None:
            # Evict the least-recently-used identity when the hard bound is hit.
            if len(self._buckets) >= self.max_keys:
                self._buckets.popitem(last=False)
            bucket = deque()
            self._buckets[key] = bucket
        while bucket and bucket[0] <= now - self.window:
            bucket.popleft()
        if len(bucket) >= self.limit:
            retry = max(1, int(self.window - (now - bucket[0])) + 1)
            self._buckets.move_to_end(key)
            return False, retry
        bucket.append(now)
        self._buckets.move_to_end(key)
        return True, 0

    @property
    def tracked_keys(self) -> int:
        return len(self._buckets)


def parse_networks(values: List[str]) -> list:
    return _networks(values)
