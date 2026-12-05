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
        dashboard_proxy_secret="proxy-secret-0123456789-abcdefghij",
        trusted_proxy_addresses=["127.0.0.1/32"],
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
                    "X-Xlab-Proxy-Secret": "proxy-secret-0123456789-abcdefghij",
                },
            )
            assert response.status_code == 200


@pytest.mark.asyncio
async def test_trusted_proxy_rejects_untrusted_peer(tmp_path):
    settings = Settings(
        environment="test",
        dashboard_auth_mode="trusted_proxy",
        dashboard_proxy_secret="proxy-secret-0123456789-abcdefghij",
        trusted_proxy_addresses=["172.16.0.1/32"],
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
                    "X-Xlab-Proxy-Secret": "proxy-secret-0123456789-abcdefghij",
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


def test_geoip_update_timestamp_and_reload_status(tmp_path):
    geo_dir = tmp_path / "geo"
    geo_dir.mkdir()
    (geo_dir / ".last-update").write_text("2026-01-01T00:00:00Z", encoding="utf-8")
    service = GeoIPService(geo_dir, enabled=False)
    service.open()
    try:
        status = service.status.as_dict()
        assert status["last_update"] == "2026-01-01T00:00:00Z"
        assert isinstance(status["age_seconds"], int)
        assert service.file_signature()
        service.reload()
        assert service.status.as_dict()["last_update"] == "2026-01-01T00:00:00Z"
    finally:
        service.close()


@pytest.mark.asyncio
async def test_migrations_are_repeatable_and_add_local_auth_tables(tmp_path):
    from app.database import Database

    path = tmp_path / "migration.db"
    first = Database(path)
    await first.initialize()
    version_rows = await first.fetchall("SELECT version FROM schema_migrations")
    versions = {row["version"] for row in version_rows}
    assert "001_initial" in versions
    assert "004_local_auth" in versions
    tables = {
        row["name"]
        for row in await first.fetchall(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }
    assert {"dashboard_users", "dashboard_sessions"}.issubset(tables)
    await first.close()

    second = Database(path)
    await second.initialize()
    assert {
        row["version"] for row in await second.fetchall("SELECT version FROM schema_migrations")
    } == versions
    await second.close()
