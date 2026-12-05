"""Standalone local administrator authentication and first-run setup."""

from __future__ import annotations

import hmac
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from ..auth import (
    DashboardIdentity,
    clear_session_cookie,
    client_ip,
    create_dashboard_session,
    hash_password,
    require_dashboard,
    require_dashboard_write,
    set_session_cookie,
    validate_password_strength,
    valid_username,
    verify_password,
    _DUMMY_PASSWORD_HASH,
)
from ..database import Database, now_ms

router = APIRouter(tags=["auth"])

_AUTH_MODE_LOCAL = "local"


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class SetupIn(LoginIn):
    display_name: str = Field(default="", max_length=128)
    instance_name: str = Field(default="xLab Threat Monitor", max_length=128)
    retention_days: int = Field(default=30, ge=1, le=3650)


class ChangePasswordIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


def _settings(request: Request):
    return request.app.state.settings


def _db(request: Request) -> Database:
    return request.app.state.db


def _limit(request: Request, name: str, key: str) -> None:
    limiter = getattr(request.app.state, name)
    allowed, retry = limiter.allow(key)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Too many authentication attempts",
            headers={"Retry-After": str(retry)},
        )


def _require_json(request: Request) -> None:
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(status_code=415, detail="Content-Type must be application/json")
    origin = request.headers.get("origin")
    if not origin:
        return
    settings = _settings(request)
    host = request.headers.get("host", "")
    try:
        origin_host = urlsplit(origin).netloc
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="Invalid Origin header") from exc
    if origin not in set(settings.allowed_origins) and origin_host != host:
        raise HTTPException(status_code=403, detail="Cross-origin authentication request rejected")


async def _user_count(db: Database) -> int:
    return int(await db.scalar("SELECT COUNT(*) FROM dashboard_users", default=0) or 0)


def _setup_token(request: Request) -> Optional[str]:
    token = getattr(request.app.state, "bootstrap_token", None)
    return str(token) if token else None


def _clear_setup_token(request: Request) -> None:
    path = getattr(request.app.state, "bootstrap_token_path", None)
    request.app.state.bootstrap_token = None
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass


def _session_payload(identity: DashboardIdentity, user: Dict[str, Any] | None = None) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "authenticated": True,
        "authMode": identity.mode,
        "principal": identity.principal,
        "csrfToken": identity.csrf_token,
    }
    if user:
        data["user"] = {
            "username": user.get("username", identity.principal),
            "displayName": user.get("display_name", ""),
            "role": user.get("role", "admin"),
        }
    return data


@router.get("/api/auth/session")
async def auth_session(request: Request):
    settings = _settings(request)
    db = _db(request)
    if settings.dashboard_auth_mode == _AUTH_MODE_LOCAL:
        try:
            identity = await require_dashboard(request)
            user = await db.fetchone(
                "SELECT username, display_name, role FROM dashboard_users WHERE username=?",
                (identity.principal,),
            )
            return _session_payload(identity, dict(user) if user else None)
        except HTTPException:
            users = await _user_count(db)
            return {
                "authenticated": False,
                "authMode": "local",
                "localAuthEnabled": True,
                "setupRequired": users == 0,
                "setupTokenRequired": bool(_setup_token(request)),
                "loginAvailable": users > 0,
            }
    try:
        identity = await require_dashboard(request)
        return _session_payload(identity)
    except HTTPException:
        return {
            "authenticated": False,
            "authMode": settings.dashboard_auth_mode,
            "localAuthEnabled": False,
            "setupRequired": False,
            "setupTokenRequired": False,
            "loginAvailable": False,
        }


@router.get("/api/setup/status")
async def setup_status(request: Request):
    settings = _settings(request)
    db = _db(request)
    if settings.dashboard_auth_mode != _AUTH_MODE_LOCAL:
        return {
            "setupRequired": False,
            "localAuthEnabled": False,
            "authMode": settings.dashboard_auth_mode,
        }
    users = await _user_count(db)
    return {
        "setupRequired": users == 0,
        "localAuthEnabled": True,
        "authMode": "local",
        "setupTokenRequired": bool(_setup_token(request)),
        "loginAvailable": users > 0,
    }


@router.post("/api/setup/initialize")
async def setup_initialize(request: Request, payload: SetupIn, response: Response):
    settings = _settings(request)
    db = _db(request)
    if settings.dashboard_auth_mode != _AUTH_MODE_LOCAL:
        raise HTTPException(status_code=404, detail="Local setup is not enabled")
    _require_json(request)
    _limit(request, "setup_limiter", f"setup:{client_ip(request)}")
    if await _user_count(db) > 0:
        raise HTTPException(status_code=409, detail="Administrator setup is already complete")
    expected_token = _setup_token(request)
    provided_token = request.headers.get("x-xlab-setup-token", "")
    if expected_token and (
        not provided_token or not hmac.compare_digest(provided_token, expected_token)
    ):
        raise HTTPException(status_code=403, detail="Invalid setup token")
    username = payload.username.strip()
    if not valid_username(username):
        raise HTTPException(
            status_code=422,
            detail="Username must be 3-64 characters using letters, numbers, . _ @ or -",
        )
    password_error = validate_password_strength(payload.password, username)
    if password_error:
        raise HTTPException(status_code=422, detail=password_error)
    user_id = uuid.uuid4().hex
    now = now_ms()
    try:
        await db.execute(
            "INSERT INTO dashboard_users "
            "(id, username, display_name, role, password_hash, created_at_ms, updated_at_ms) "
            "VALUES (?, ?, ?, 'admin', ?, ?, ?)",
            (
                user_id,
                username,
                payload.display_name.strip() or username,
                hash_password(payload.password),
                now,
                now,
            ),
        )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=409, detail="Administrator setup is already complete"
        ) from exc
    await db.set_setting("instance_name", payload.instance_name.strip() or settings.app_name)
    await db.set_setting("retention_days", int(payload.retention_days))
    await db.set_setting("setup_completed_ms", now)
    session = await create_dashboard_session(
        db,
        user_id,
        settings.session_ttl_hours,
        client_ip(request),
        request.headers.get("user-agent", ""),
    )
    set_session_cookie(response, session["token"], settings)
    _clear_setup_token(request)
    return {
        "authenticated": True,
        "authMode": "local",
        "user": {
            "username": username,
            "displayName": payload.display_name.strip() or username,
            "role": "admin",
        },
        "csrfToken": session["csrf_token"],
        "expiresAt": datetime.fromtimestamp(
            session["expires_ms"] / 1000, tz=timezone.utc
        ).isoformat().replace("+00:00", "Z"),
    }


@router.post("/api/auth/login")
async def login(request: Request, payload: LoginIn, response: Response):
    settings = _settings(request)
    db = _db(request)
    if settings.dashboard_auth_mode != _AUTH_MODE_LOCAL:
        raise HTTPException(status_code=404, detail="Local login is not enabled")
    _require_json(request)
    username = payload.username.strip()
    ip = client_ip(request)
    _limit(request, "login_limiter", f"login-ip:{ip}")
    _limit(request, "login_limiter", f"login-user:{username.lower()[:64]}")
    user = await db.fetchone(
        "SELECT id, username, display_name, role, password_hash, disabled "
        "FROM dashboard_users WHERE username=? COLLATE NOCASE",
        (username,),
    )
    encoded = str(user["password_hash"]) if user is not None else _DUMMY_PASSWORD_HASH
    valid = verify_password(payload.password, encoded)
    if user is None or not valid or bool(user["disabled"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    now = now_ms()
    await db.execute(
        "UPDATE dashboard_users SET last_login_ms=?, updated_at_ms=? WHERE id=?",
        (now, now, user["id"]),
    )
    session = await create_dashboard_session(
        db,
        str(user["id"]),
        settings.session_ttl_hours,
        ip,
        request.headers.get("user-agent", ""),
    )
    set_session_cookie(response, session["token"], settings)
    return {
        "authenticated": True,
        "authMode": "local",
        "user": {
            "username": user["username"],
            "displayName": user["display_name"],
            "role": user["role"],
        },
        "csrfToken": session["csrf_token"],
        "expiresAt": datetime.fromtimestamp(
            session["expires_ms"] / 1000, tz=timezone.utc
        ).isoformat().replace("+00:00", "Z"),
    }


@router.post("/api/auth/logout")
async def logout(
    request: Request,
    response: Response,
    identity: DashboardIdentity = Depends(require_dashboard_write),
):
    if identity.mode == "local" and identity.session_id:
        await _db(request).execute(
            "UPDATE dashboard_sessions SET revoked_at_ms=? WHERE id=?",
            (now_ms(), identity.session_id),
        )
    clear_session_cookie(response, _settings(request))
    return {"ok": True}


@router.post("/api/auth/change-password")
async def change_password(
    request: Request,
    payload: ChangePasswordIn,
    identity: DashboardIdentity = Depends(require_dashboard_write),
):
    if identity.mode != "local":
        raise HTTPException(status_code=400, detail="Local authentication is not active")
    db = _db(request)
    user = await db.fetchone(
        "SELECT id, password_hash FROM dashboard_users WHERE username=?",
        (identity.principal,),
    )
    if user is None or not verify_password(payload.current_password, str(user["password_hash"])):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    password_error = validate_password_strength(payload.new_password, identity.principal)
    if password_error:
        raise HTTPException(status_code=422, detail=password_error)
    await db.execute(
        "UPDATE dashboard_users SET password_hash=?, updated_at_ms=? WHERE id=?",
        (hash_password(payload.new_password), now_ms(), user["id"]),
    )
    # Revoke every other session after a credential change.
    await db.execute(
        "UPDATE dashboard_sessions SET revoked_at_ms=? "
        "WHERE user_id=? AND revoked_at_ms IS NULL AND id<>?",
        (now_ms(), user["id"], identity.session_id or ""),
    )
    return {"ok": True}
