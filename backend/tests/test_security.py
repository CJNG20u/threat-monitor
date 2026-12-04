from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.geoip import GeoIPService
from app.main import create_app


@pytest.mark.asyncio
async def test_trusted_proxy_mode_fails_closed_and_accepts_only_proxy_identity(tmp_path):
    settings = Settings(
        environment="test",
        dashboard_auth_mode="trusted_proxy",
        dashboard_proxy_secret="proxy-secret",
        trusted_proxy_cidrs=["127.0.0.1/32"],
        data_dir=tmp_path,
        db_path=tmp_path / "db.sqlite",
        geoip_dir=tmp_path / "geoip",
        geoip_enabled=False,
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app, client=("127.0.0.1", 40000))
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            assert (await client.get("/api/servers")).status_code == 403
            assert (
                await client.get("/api/servers", headers={"X-Xlab-User": "operator"})
            ).status_code == 403
            assert (
                await client.get(
                    "/api/servers",
                    headers={"X-Xlab-User": "operator", "X-Xlab-Proxy-Secret": "wrong"},
                )
            ).status_code == 403
            response = await client.get(
                "/api/servers",
                headers={
                    "X-Xlab-User": "operator",
                    "X-Xlab-Proxy-Secret": "proxy-secret",
                },
            )
            assert response.status_code == 200


@pytest.mark.asyncio
async def test_trusted_proxy_rejects_untrusted_peer(tmp_path):
    settings = Settings(
        environment="test",
        dashboard_auth_mode="trusted_proxy",
        dashboard_proxy_secret="proxy-secret",
        trusted_proxy_cidrs=["172.16.0.0/12"],
        data_dir=tmp_path,
        db_path=tmp_path / "db.sqlite",
        geoip_dir=tmp_path / "geoip",
        geoip_enabled=False,
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app, client=("203.0.113.9", 40000))
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            response = await client.get(
                "/api/servers",
                headers={
                    "X-Xlab-User": "operator",
                    "X-Xlab-Proxy-Secret": "proxy-secret",
                },
            )
            assert response.status_code == 403


def test_disabled_auth_is_refused_in_production(tmp_path):
    with pytest.raises(ValueError):
        Settings(
            environment="production",
            dashboard_auth_mode="disabled",
            data_dir=tmp_path,
            db_path=tmp_path / "db.sqlite",
            geoip_dir=tmp_path / "geoip",
        )


def test_geoip_absence_never_invents_coordinates(tmp_path):
    service = GeoIPService(tmp_path / "missing", enabled=False)
    service.open()
    try:
        for address in ("127.0.0.1", "10.0.0.5", "::1", "203.0.113.10", "2001:db8::1"):
            geo = service.lookup(address)
            assert geo["country_code"] == "XX"
            assert geo["latitude"] == 0.0
            assert geo["longitude"] == 0.0
            assert geo["has_location"] is False
    finally:
        service.close()


@pytest.mark.asyncio
async def test_agent_outage_detection(client, app):
    from .conftest import create_server, enroll

    server = await create_server(client)
    enrolled = await enroll(client, server)
    await client.post(
        "/api/agent/heartbeat",
        headers={"Authorization": f"Bearer {enrolled['agent_token']}"},
        json={
            "cpu_usage": 5,
            "ram_usage": 10,
            "disk_usage": 20,
            "services": {"caddy": "active"},
        },
    )
    assert (await client.get(f"/api/servers/{server['id']}")).json()["status"] == "online"
    stale = int((datetime.now(timezone.utc) - timedelta(minutes=10)).timestamp() * 1000)
    await app.state.db.execute(
        "UPDATE servers SET last_heartbeat_ms=? WHERE id=?", (stale, server["id"])
    )
    detail = (await client.get(f"/api/servers/{server['id']}")).json()
    assert detail["status"] == "offline"
    assert detail["agentStatus"] == "disconnected"
