from __future__ import annotations

from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.main import ListenerBoundary, create_app


def local_settings(tmp_path: Path, **overrides) -> Settings:
    values = dict(
        environment="test",
        dashboard_auth_mode="local",
        data_dir=tmp_path,
        db_path=tmp_path / "db.sqlite",
        geoip_dir=tmp_path / "geoip",
        geoip_enabled=False,
        login_requests_per_minute=20,
        setup_requests_per_minute=20,
    )
    values.update(overrides)
    return Settings(**values)


def read_setup_token(settings: Settings) -> str:
    return (settings.db_path.parent / "setup-token").read_text(encoding="utf-8").strip()


async def initialize(client: AsyncClient, token: str):
    return await client.post(
        "/api/setup/initialize",
        headers={"X-Xlab-Setup-Token": token, "Content-Type": "application/json"},
        json={
            "username": "admin",
            "display_name": "Administrator",
            "password": "correct-horse-battery-staple",
        },
    )


@pytest.mark.asyncio
async def test_first_run_setup_login_session_and_csrf(tmp_path):
    settings = local_settings(tmp_path)
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app, client=("127.0.0.1", 40000))
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            status = (await client.get("/api/setup/status")).json()
            assert status["setupRequired"] is True
            assert status["setupTokenRequired"] is True

            missing_token = await client.post(
                "/api/setup/initialize",
                json={"username": "admin", "password": "correct-horse-battery-staple"},
            )
            assert missing_token.status_code == 403

            setup = await initialize(client, read_setup_token(settings))
            assert setup.status_code == 200, setup.text
            assert setup.json()["authenticated"] is True
            assert setup.json()["csrfToken"]
            assert "xlab_session" in client.cookies

            session = (await client.get("/api/auth/session")).json()
            assert session["authenticated"] is True
            assert session["authMode"] == "local"
            assert session["user"]["username"] == "admin"

            csrf = session["csrfToken"]
            payload = {
                "apiBaseUrl": "",
                "wsBaseUrl": "",
                "dataRetentionDays": 30,
            }
            no_csrf = await client.put("/api/settings", json=payload)
            assert no_csrf.status_code == 403
            with_csrf = await client.put(
                "/api/settings",
                json=payload,
                headers={"X-CSRF-Token": csrf},
            )
            assert with_csrf.status_code == 200

            logout = await client.post(
                "/api/auth/logout", headers={"X-CSRF-Token": csrf}
            )
            assert logout.status_code == 200
            session = (await client.get("/api/auth/session")).json()
            assert session["authenticated"] is False
            assert session["setupRequired"] is False
            assert session["loginAvailable"] is True

            login = await client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "correct-horse-battery-staple"},
            )
            assert login.status_code == 200
            assert login.json()["csrfToken"]


@pytest.mark.asyncio
async def test_login_rate_limit_and_generic_failure(tmp_path):
    settings = local_settings(tmp_path, login_requests_per_minute=2)
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app, client=("127.0.0.1", 40000))
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            assert (await initialize(client, read_setup_token(settings))).status_code == 200
            await client.post("/api/auth/logout", headers={"X-CSRF-Token": (await client.get("/api/auth/session")).json()["csrfToken"]})
            first = await client.post(
                "/api/auth/login", json={"username": "admin", "password": "wrong"}
            )
            assert first.status_code == 401
            assert first.json()["detail"] == "Invalid username or password"
            second = await client.post(
                "/api/auth/login", json={"username": "admin", "password": "wrong"}
            )
            assert second.status_code in {401, 429}
            third = await client.post(
                "/api/auth/login", json={"username": "admin", "password": "wrong"}
            )
            assert third.status_code == 429


@pytest.mark.asyncio
async def test_configured_setup_token_is_required(tmp_path):
    settings = local_settings(
        tmp_path, dashboard_setup_token="setup-token-0123456789-abcdef"
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app, client=("127.0.0.1", 40000))
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            assert (await client.get("/api/setup/status")).json()["setupTokenRequired"] is True
            assert (
                await client.post(
                    "/api/setup/initialize",
                    headers={"X-Xlab-Setup-Token": "wrong"},
                    json={"username": "admin", "password": "correct-horse-battery-staple"},
                )
            ).status_code == 403
            assert (
                await initialize(client, "setup-token-0123456789-abcdef")
            ).status_code == 200


@pytest.mark.asyncio
async def test_listener_route_isolation(tmp_path):
    settings = local_settings(
        tmp_path,
        dashboard_auth_mode="token",
        dashboard_api_token="listener-token-0123456789-abcdef",
    )
    app = create_app(settings)
    dashboard = ListenerBoundary(app, "dashboard")
    agent = ListenerBoundary(app, "agent")
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=dashboard, client=("127.0.0.1", 40000)),
            base_url="http://testserver",
            headers={"Authorization": "Bearer listener-token-0123456789-abcdef"},
        ) as dash_client:
            assert (await dash_client.get("/api/servers")).status_code == 200
            assert (await dash_client.get("/api/agent/enroll")).status_code == 404
            assert (await dash_client.get("/ws/events")).status_code == 404

        async with AsyncClient(
            transport=ASGITransport(app=agent, client=("127.0.0.1", 40000)),
            base_url="http://testserver",
        ) as agent_client:
            assert (await agent_client.get("/health")).status_code == 200
            assert (await agent_client.get("/api/servers")).status_code == 404
            assert (await agent_client.get("/api/overview")).status_code == 404
            assert (
                await agent_client.get("/api/agent/../api/overview")
            ).status_code == 404
            enroll = await agent_client.post(
                "/api/agent/enroll", json={"enrollment_token": "x" * 40}
            )
            assert enroll.status_code == 401


@pytest.mark.asyncio
async def test_streaming_request_size_limit_rejects_chunked_body():
    from app.middleware import RequestSizeLimitMiddleware

    async def downstream(scope, receive, send):
        body = b""
        while True:
            message = await receive()
            if message["type"] != "http.request":
                break
            body += message.get("body") or b""
            if not message.get("more_body"):
                break
        from starlette.responses import JSONResponse

        await JSONResponse({"size": len(body)})(scope, receive, send)

    middleware = RequestSizeLimitMiddleware(downstream, max_bytes=8)
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/agent/events",
        "headers": [],
        "query_string": b"",
    }
    chunks = [
        {"type": "http.request", "body": b"12345", "more_body": True},
        {"type": "http.request", "body": b"67890", "more_body": False},
    ]

    async def receive():
        return chunks.pop(0)

    sent = []

    async def send(message):
        sent.append(message)

    await middleware(scope, receive, send)
    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 413
