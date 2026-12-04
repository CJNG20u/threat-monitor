from __future__ import annotations

import os
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.main import create_app

TOKEN = "static-test-dashboard-token-0123456789"


def make_settings(tmp_path: Path, **overrides) -> Settings:
    values = dict(
        environment="test",
        dashboard_auth_mode="token",
        dashboard_api_token=TOKEN,
        data_dir=tmp_path,
        db_path=tmp_path / "db.sqlite",
        geoip_dir=tmp_path / "geoip",
        geoip_enabled=False,
        static_dir=tmp_path / "static",
        agent_allowed_addresses=["127.0.0.1/32"],
    )
    values.update(overrides)
    return Settings(**values)


def write_frontend(root: Path) -> None:
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<html><body>approved shell</body></html>", encoding="utf-8")
    (root / "assets" / "app-abc.js").write_text("console.log('x')", encoding="utf-8")
    (root / "sw.js").write_text("self.addEventListener('install',()=>{})", encoding="utf-8")
    (root / "manifest.webmanifest").write_text('{"name":"x"}', encoding="utf-8")
    (root / "icon.svg").write_text("<svg/>", encoding="utf-8")


@pytest.mark.asyncio
async def test_fastapi_serves_pwa_with_spa_fallback_and_safe_404s(tmp_path):
    settings = make_settings(tmp_path)
    write_frontend(settings.static_dir)
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            index = await client.get("/")
            assert index.status_code == 200
            assert "approved shell" in index.text
            assert index.headers["cache-control"].startswith("no-cache")
            assert index.headers["content-security-policy"]
            assert index.headers["x-content-type-options"] == "nosniff"

            spa = await client.get("/events/live")
            assert spa.status_code == 200
            assert "approved shell" in spa.text
            assert spa.headers["cache-control"].startswith("no-cache")

            asset = await client.get("/assets/app-abc.js")
            assert asset.status_code == 200
            assert "javascript" in asset.headers["content-type"]
            assert "immutable" in asset.headers["cache-control"]

            manifest = await client.get("/manifest.webmanifest")
            assert manifest.status_code == 200
            assert manifest.headers["content-type"].startswith("application/manifest+json")

            worker = await client.get("/sw.js")
            assert worker.status_code == 200
            assert worker.headers["cache-control"].startswith("no-cache")

            missing_asset = await client.get("/assets/does-not-exist.js")
            assert missing_asset.status_code == 404
            assert "approved shell" not in missing_asset.text
            assert missing_asset.headers["cache-control"].startswith("no-cache")

            missing_api = await client.get("/api/does-not-exist")
            assert missing_api.status_code == 404
            assert "approved shell" not in missing_api.text


@pytest.mark.asyncio
async def test_security_headers_apply_to_api_errors(tmp_path):
    settings = make_settings(tmp_path)
    write_frontend(settings.static_dir)
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            response = await client.get("/api/overview")
            assert response.status_code == 401
            assert response.headers["cache-control"].startswith("no-cache")
            assert response.headers["x-content-type-options"] == "nosniff"
            assert response.headers["x-frame-options"] == "DENY"
            assert response.headers["referrer-policy"] == "no-referrer"
            assert response.headers["cross-origin-resource-policy"] == "same-origin"
            assert "default-src 'self'" in response.headers["content-security-policy"]
            assert "unsafe-eval" not in response.headers["content-security-policy"]


@pytest.mark.asyncio
async def test_trusted_proxy_header_spoofing_and_direct_access_fail_closed(tmp_path):
    secret = "trusted-proxy-secret-0123456789-abcdef"
    settings = make_settings(
        tmp_path,
        dashboard_auth_mode="trusted_proxy",
        dashboard_api_token="",
        dashboard_proxy_secret=secret,
        trusted_proxy_addresses=["127.0.0.1/32"],
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app, client=("127.0.0.1", 41000)),
            base_url="http://testserver",
        ) as client:
            assert (
                await client.get("/api/servers", headers={"X-Xlab-User": "spoofed"})
            ).status_code == 403
            assert (
                await client.get(
                    "/api/servers",
                    headers={"X-Xlab-User": "spoofed", "X-Xlab-Proxy-Secret": "wrong"},
                )
            ).status_code == 403
            assert (
                await client.get(
                    "/api/servers",
                    headers={"X-Xlab-User": "spoofed", "X-Xlab-Proxy-Secret": secret},
                )
            ).status_code == 200

        async with AsyncClient(
            transport=ASGITransport(app=app, client=("203.0.113.9", 41000)),
            base_url="http://testserver",
        ) as untrusted:
            assert (
                await untrusted.get(
                    "/api/servers",
                    headers={"X-Xlab-User": "spoofed", "X-Xlab-Proxy-Secret": secret},
                )
            ).status_code == 403

        async with AsyncClient(
            transport=ASGITransport(app=app, client=("127.0.0.1", 41000)),
            base_url="http://testserver",
        ) as proxy:
            assert (
                await proxy.get(
                    "/api/servers", headers={"X-Xlab-Proxy-Secret": secret}
                )
            ).status_code == 401
            assert (
                await proxy.get(
                    "/api/servers",
                    headers=[
                        ("X-Xlab-User", "first"),
                        ("X-Xlab-User", "second"),
                        ("X-Xlab-Proxy-Secret", secret),
                    ],
                )
            ).status_code in {400, 422}


def test_production_secrets_are_validated(tmp_path):
    with pytest.raises(ValueError):
        make_settings(
            tmp_path,
            environment="production",
            dashboard_auth_mode="trusted_proxy",
            dashboard_proxy_secret="",
        )
    with pytest.raises(ValueError):
        make_settings(
            tmp_path,
            environment="production",
            dashboard_auth_mode="trusted_proxy",
            dashboard_proxy_secret="xlab-change-this-proxy-secret",
        )
    with pytest.raises(ValueError):
        make_settings(
            tmp_path,
            environment="production",
            dashboard_auth_mode="trusted_proxy",
            dashboard_proxy_secret="short",
        )
    with pytest.raises(ValueError):
        make_settings(
            tmp_path,
            dashboard_auth_mode="trusted_proxy",
            dashboard_proxy_secret="long-enough-secret-0123456789-abcdef",
            trusted_proxy_addresses=["172.16.0.0/12"],
        )


@pytest.mark.asyncio
async def test_agent_api_rejects_untrusted_peer_before_credentials(tmp_path):
    settings = make_settings(tmp_path, agent_allowed_addresses=["172.16.0.1/32"])
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app, client=("203.0.113.9", 41000)),
            base_url="http://testserver",
        ) as client:
            response = await client.post(
                "/api/agent/enroll", json={"enrollment_token": "x" * 40}
            )
            assert response.status_code == 403

        async with AsyncClient(
            transport=ASGITransport(app=app, client=("172.16.0.1", 41000)),
            base_url="http://testserver",
        ) as allowed:
            response = await allowed.post(
                "/api/agent/enroll", json={"enrollment_token": "x" * 40}
            )
            assert response.status_code == 401
