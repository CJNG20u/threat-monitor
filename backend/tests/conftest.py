from __future__ import annotations

import os

os.environ.setdefault("DASHBOARD_AUTH_MODE", "token")
os.environ.setdefault("DASHBOARD_API_TOKEN", "test-import-token-0123456789-abcdef")
os.environ.setdefault("DASHBOARD_PROXY_SECRET", "test-import-secret-0123456789-abcdef")

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.main import create_app

DASHBOARD_TOKEN = "test-dashboard-token-0123456789-abcdef"


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        environment="test",
        dashboard_auth_mode="token",
        dashboard_api_token=DASHBOARD_TOKEN,
        data_dir=tmp_path,
        db_path=tmp_path / "threat-monitor.db",
        geoip_dir=tmp_path / "geoip",
        geoip_enabled=False,
        max_batch_events=25,
        retention_days=30,
        public_url="https://monitor.test",
    )


@pytest_asyncio.fixture
async def app(settings):
    application = create_app(settings)
    async with application.router.lifespan_context(application):
        yield application


@pytest_asyncio.fixture
async def client(app):
    transport = ASGITransport(app=app)
    async with AsyncClient(
        transport=transport,
        base_url="http://testserver",
        headers={"Authorization": f"Bearer {DASHBOARD_TOKEN}"},
    ) as http_client:
        yield http_client


async def create_server(client: AsyncClient, name: str = "edge-01") -> Dict[str, Any]:
    response = await client.post(
        "/api/servers",
        json={
            "name": name,
            "hostname": f"{name}.example.test",
            "ipAddress": "198.51.100.10",
            "countryCode": "DE",
            "countryName": "Germany",
            "city": "Frankfurt",
            "latitude": 50.1109,
            "longitude": 8.6821,
            "firewallBackend": "nftables",
            "enableCaddy": True,
            "enableSshMonitor": True,
            "mtlsEnabled": True,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


async def enroll(client: AsyncClient, server: Dict[str, Any]) -> Dict[str, Any]:
    token = server["enrollment"]["token"]
    response = await client.post(
        "/api/agent/enroll",
        json={
            "enrollment_token": token,
            "agent_version": "1.0.0",
            "os": "Debian 12",
            "kernel": "6.1.0-amd64",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def event_payload(**overrides: Any) -> Dict[str, Any]:
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "Caddy",
        "classification": "Allowed connection",
        "source_ip": "203.0.113.50",
        "source_port": 51234,
        "destination_port": 443,
        "protocol": "HTTPS",
        "domain": "monitor.test",
        "http_method": "GET",
        "http_path": "/health",
        "http_status": 200,
        "response_time_ms": 12.5,
        "user_agent": "fixture-agent/1.0",
        "raw_log_summary": "fixture caddy request",
        "dedupe_key": "fixture-1",
    }
    payload.update(overrides)
    return payload


async def ingest(
    client: AsyncClient, agent_token: str, events: list[Dict[str, Any]]
) -> Dict[str, Any]:
    response = await client.post(
        "/api/agent/events",
        json={"events": events, "agent_version": "1.0.0"},
        headers={"Authorization": f"Bearer {agent_token}"},
    )
    return {
        "status": response.status_code,
        "json": response.json() if response.content else None,
    }
