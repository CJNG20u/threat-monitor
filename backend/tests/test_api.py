from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from app.retention import RetentionManager

from .conftest import DASHBOARD_TOKEN, create_server, enroll, event_payload, ingest


@pytest.mark.asyncio
async def test_health_open(client):
    response = await client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "alive"
    ready = await client.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["checks"]["database"] is True


@pytest.mark.asyncio
async def test_dashboard_auth_fails_closed(app):
    from httpx import ASGITransport, AsyncClient

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as anon:
        assert (await anon.get("/api/overview")).status_code == 401
        assert (await anon.get("/api/servers")).status_code == 401
        assert (await anon.get("/api/servers", headers={"Authorization": "Bearer wrong"})).status_code == 401


@pytest.mark.asyncio
async def test_server_creation_and_one_time_enrollment(client, app):
    server = await create_server(client)
    assert server["name"] == "edge-01"
    assert server["agentStatus"] == "disconnected"
    token = server["enrollment"]["token"]
    assert token.startswith("xlab_enroll_")
    assert server["enrollment"]["installCommand"]
    # The plaintext token is never persisted, only its SHA-256 digest.
    row = await app.state.db.fetchone("SELECT token_hash, token_prefix FROM agent_credentials LIMIT 1")
    assert row["token_hash"] != token
    enrolled = await enroll(client, server)
    assert enrolled["server_id"] == server["id"]
    assert enrolled["agent_token"].startswith("xlab_agent_")
    # One-time token cannot be replayed.
    replay = await client.post(
        "/api/agent/enroll", json={"enrollment_token": token, "agent_version": "1.0.0"}
    )
    assert replay.status_code == 401


@pytest.mark.asyncio
async def test_credential_isolation_and_revocation(client, app):
    server = await create_server(client)
    enrolled = await enroll(client, server)
    agent_token = enrolled["agent_token"]
    # Agent credential cannot read dashboard analytics.
    response = await client.get(
        "/api/overview", headers={"Authorization": f"Bearer {agent_token}"}
    )
    assert response.status_code == 401
    # Revoking the credential stops ingestion immediately.
    revoked = await client.post(f"/api/servers/{server['id']}/revoke-credential")
    assert revoked.status_code == 200
    result = await ingest(client, agent_token, [event_payload()])
    assert result["status"] == 401


@pytest.mark.asyncio
async def test_agent_credential_rotation_revokes_previous_token(client):
    server = await create_server(client)
    old_token = (await enroll(client, server))["agent_token"]
    rotated = await client.post(f"/api/servers/{server['id']}/rotate-credential")
    assert rotated.status_code == 200
    assert rotated.json()["token"].startswith("xlab_enroll_")

    old_use = await ingest(client, old_token, [event_payload(dedupe_key="old-cred")])
    assert old_use["status"] == 401

    enrollment = await client.post(
        "/api/agent/enroll", json={"enrollment_token": rotated.json()["token"]}
    )
    assert enrollment.status_code == 200
    new_token = enrollment.json()["agent_token"]
    assert new_token != old_token
    accepted = await ingest(client, new_token, [event_payload(dedupe_key="new-cred")])
    assert accepted["status"] == 200
    assert accepted["json"]["accepted"] == 1


@pytest.mark.asyncio
async def test_event_ingestion_dedupe_and_redaction(client, app):
    server = await create_server(client)
    enrolled = await enroll(client, server)
    agent_token = enrolled["agent_token"]
    secret_event = event_payload(
        raw_log_summary=(
            "Authorization: Bearer supersecret Cookie: session=abcdef "
            "xlab_session=session-token password=hunter2 api_key=verysecret"
        )
    )
    first = await ingest(client, agent_token, [secret_event])
    assert first["status"] == 200
    assert first["json"]["accepted"] == 1
    second = await ingest(client, agent_token, [secret_event])
    assert second["json"]["accepted"] == 0
    assert second["json"]["duplicates"] == 1
    events = (await client.get("/api/events?range=24h")).json()
    assert len(events) == 1
    summary = events[0]["rawLogSummary"]
    assert "supersecret" not in summary
    assert "hunter2" not in summary
    assert "verysecret" not in summary
    assert "session-token" not in summary
    assert "REDACTED" in summary
    assert events[0]["vpsId"] == server["id"]


@pytest.mark.asyncio
async def test_caddy_sensitive_fields_are_redacted_and_queries_stripped(client):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    secret = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
    from urllib.parse import quote
    encoded_path = quote(f"/reset/{secret}", safe="")
    event = event_payload(
        http_path=encoded_path,
        raw_log_summary=(
            f"client_certificate_subject=CN=private-client client_certificate_serial=DEADBEEF "
            f"Cookie: session=secret-cookie Authorization: Bearer {secret}"
        ),
        dedupe_key="redaction-mtls",
    )
    assert (await ingest(client, token, [event]))["json"]["accepted"] == 1
    stored = (await client.get("/api/events?range=24h")).json()[0]
    assert stored["httpPath"] == "/[REDACTED]"
    for value in (secret, "private-client", "DEADBEEF", "secret-cookie"):
        assert value not in stored["rawLogSummary"]


@pytest.mark.asyncio
async def test_invalid_payload_and_future_timestamp(client):
    server = await create_server(client)
    enrolled = await enroll(client, server)
    agent_token = enrolled["agent_token"]
    future = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    result = await ingest(client, agent_token, [event_payload(timestamp=future)])
    assert result["status"] == 200
    assert result["json"]["rejected"] == 1
    assert result["json"]["results"][0]["status"] == "rejected"
    bad_ip = await ingest(client, agent_token, [event_payload(source_ip="not-an-ip")])
    assert bad_ip["status"] == 200
    assert bad_ip["json"]["rejected"] == 1
    # Validation errors never echo the submitted value.
    assert "not-an-ip" not in str(bad_ip["json"])


@pytest.mark.asyncio
async def test_identical_agent_ids_are_scoped_per_server(client):
    first = await create_server(client, "edge-a")
    second = await create_server(client, "edge-b")
    t1 = (await enroll(client, first))["agent_token"]
    t2 = (await enroll(client, second))["agent_token"]
    shared = event_payload(dedupe_key="same-line")
    shared["event_id"] = "same-agent-event-id"
    assert (await ingest(client, t1, [shared]))["json"]["accepted"] == 1
    assert (await ingest(client, t2, [shared]))["json"]["accepted"] == 1
    events = (await client.get("/api/events?range=24h")).json()
    assert {item["vpsId"] for item in events} == {first["id"], second["id"]}


@pytest.mark.asyncio
async def test_heartbeat_and_server_metrics(client):
    server = await create_server(client)
    enrolled = await enroll(client, server)
    response = await client.post(
        "/api/agent/heartbeat",
        headers={"Authorization": f"Bearer {enrolled['agent_token']}"},
        json={
            "agent_version": "1.0.0",
            "os": "Debian 12",
            "kernel": "6.1.0-amd64",
            "uptime_seconds": 12345,
            "cpu_usage": 12.5,
            "ram_usage": 31.2,
            "disk_usage": 44.0,
            "services": {
                "caddy": "active",
                "firewall": "active",
                "firewallBackend": "nftables",
                "sshMonitor": "active",
                "mtlsEnabled": True,
            },
            "queue_depth": 7,
            "dropped_events": 2,
            "rejected_events": 1,
            "delivery_failures": 3,
            "collectors": {
                "caddy_access": {
                    "configured": True,
                    "active": False,
                    "detail": "log file not readable",
                }
            },
        },
    )
    assert response.status_code == 200
    detail = (await client.get(f"/api/servers/{server['id']}")).json()
    assert detail["status"] == "online"
    assert detail["agentStatus"] == "connected"
    assert detail["cpuUsage"] == 12.5
    assert detail["services"]["caddy"] == "active"
    assert detail["agentHealth"]["queueDepth"] == 7
    assert detail["agentHealth"]["droppedEvents"] == 2
    assert detail["agentHealth"]["rejectedEvents"] == 1
    assert detail["agentHealth"]["deliveryFailures"] == 3
    assert detail["agentHealth"]["collectors"]["caddy_access"]["active"] is False


@pytest.mark.asyncio
async def test_analytics_contract(client):
    server = await create_server(client)
    enrolled = await enroll(client, server)
    token = enrolled["agent_token"]
    events = [
        event_payload(
            classification="Country restriction",
            source_ip="203.0.113.10",
            http_status=403,
            dedupe_key="country",
        ),
        event_payload(
            classification="Suspicious HTTP request",
            source_ip="203.0.113.11",
            http_status=404,
            dedupe_key="http",
        ),
        event_payload(
            source="Linux firewall",
            classification="Firewall blocked connection",
            source_ip="203.0.113.12",
            destination_port=22,
            protocol="TCP",
            domain=None,
            http_method=None,
            http_path=None,
            http_status=None,
            firewall_engine="nftables",
            dedupe_key="fw",
        ),
        event_payload(
            source="SSH",
            classification="SSH authentication failure",
            source_ip="203.0.113.13",
            destination_port=22,
            protocol="SSH",
            username="root",
            auth_method="password",
            dedupe_key="ssh-fail",
        ),
        event_payload(
            source="SSH",
            classification="Successful authentication",
            source_ip="198.51.100.20",
            destination_port=22,
            protocol="SSH",
            username="deploy",
            auth_method="publickey",
            dedupe_key="ssh-ok",
        ),
        event_payload(
            source="mTLS",
            classification="mTLS rejection",
            source_ip="203.0.113.14",
            protocol="TLS",
            destination_port=443,
            dedupe_key="mtls",
        ),
    ]
    result = await ingest(client, token, events)
    assert result["status"] == 200
    assert result["json"]["accepted"] == 6

    overview = (await client.get("/api/overview?range=24h")).json()
    assert overview["stats"]["totalRequests"]["value"] == 2
    assert overview["stats"]["blockedConnections"]["value"] == 3
    assert overview["stats"]["allowedConnections"]["value"] == 1
    assert overview["stats"]["failedAuthAttempts"]["value"] == 1
    assert overview["stats"]["rejectedMtlsConnections"]["value"] == 1
    assert len(overview["trafficSeries"]) == 24

    caddy = (await client.get("/api/analytics/caddy?range=24h")).json()
    assert caddy["summary"]["totalRequests"] == 2
    assert caddy["summary"]["deniedRequests"] == 1
    assert caddy["summary"]["mtlsRejections"] == 1
    assert caddy["domains"] == ["monitor.test"]
    assert any(item["name"] == "401 / 403" for item in caddy["statusCodes"])

    firewall = (await client.get("/api/analytics/firewall?range=24h")).json()
    assert firewall["summary"]["totalBlocked"] == 1
    assert firewall["topPorts"][0]["port"] == 22
    assert firewall["topPorts"][0]["service"] == "SSH"

    ssh = (await client.get("/api/analytics/ssh?range=24h")).json()
    assert ssh["summary"]["failedLogins"] == 1
    assert ssh["summary"]["successfulLogins"] == 1
    assert ssh["topUsernames"][0]["username"] == "root"

    countries = (await client.get("/api/analytics/countries?range=24h")).json()
    assert countries == []
    ports = (await client.get("/api/analytics/ports?range=24h")).json()
    assert any(p["port"] == 22 for p in ports)
    traffic = (await client.get("/api/analytics/traffic?range=24h")).json()
    assert len(traffic) == 24


@pytest.mark.asyncio
async def test_server_and_time_filters(client, app):
    first = await create_server(client, "edge-01")
    second = await create_server(client, "edge-02")
    t1 = (await enroll(client, first))["agent_token"]
    t2 = (await enroll(client, second))["agent_token"]
    await ingest(client, t1, [event_payload(dedupe_key="a")])
    await ingest(client, t2, [event_payload(dedupe_key="b")])
    all_overview = (await client.get("/api/overview?range=24h&server_id=all")).json()
    assert all_overview["stats"]["totalRequests"]["value"] == 2
    one = (await client.get(f"/api/overview?range=24h&server_id={first['id']}")).json()
    assert one["stats"]["totalRequests"]["value"] == 1
    empty = (await client.get("/api/overview?range=1h&server_id=nonexistent")).json()
    assert empty["stats"]["totalRequests"]["value"] == 0
    assert empty["topCountries"] == []
    # Old events fall outside the 1h preset but remain in the 7d preset.
    old = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    await ingest(client, t1, [event_payload(timestamp=old, dedupe_key="old")])
    recent = (await client.get(f"/api/overview?range=1h&server_id={first['id']}")).json()
    assert recent["stats"]["totalRequests"]["value"] == 1
    week = (await client.get(f"/api/overview?range=7d&server_id={first['id']}")).json()
    assert week["stats"]["totalRequests"]["value"] == 2


@pytest.mark.asyncio
async def test_ipv4_ipv6_and_ip_intelligence(client):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    await ingest(
        client,
        token,
        [
            event_payload(source_ip="2001:4860:4860::8888", dedupe_key="v6"),
            event_payload(source_ip="203.0.113.77", dedupe_key="v4"),
        ],
    )
    v6 = (await client.get("/api/ip/2001:4860:4860::8888")).json()
    assert v6["ip"] == "2001:4860:4860::8888"
    assert v6["totalEvents"] == 1
    assert v6["geo"]["countryCode"] == "XX"
    assert v6["geo"]["hasLocation"] is False
    assert v6["reputation"]["providerConfigured"] is False
    assert (await client.get("/api/ip/not-an-ip")).status_code == 400


@pytest.mark.asyncio
async def test_settings_never_enable_demo_mode(client):
    response = await client.get("/api/settings")
    assert response.status_code == 200
    body = response.json()
    assert body["demoMode"] is False
    body["demoMode"] = True
    body["dataRetentionDays"] = 90
    updated = await client.put("/api/settings", json=body)
    assert updated.status_code == 200
    assert updated.json()["demoMode"] is False
    assert (await client.get("/api/settings")).json()["dataRetentionDays"] == 90


@pytest.mark.asyncio
async def test_system_status_exposes_storage_and_retention(client):
    response = await client.get("/api/system/status")
    assert response.status_code == 200
    body = response.json()
    assert "databaseSizeBytes" in body
    assert "eventCount" in body
    assert "storageLimitBytes" in body
    assert "availableStorageBytes" in body
    assert body["retentionDays"] >= 1
    assert "geoip" in body


@pytest.mark.asyncio
async def test_delete_server_returns_204(client):
    server = await create_server(client)
    response = await client.delete(f"/api/servers/{server['id']}")
    assert response.status_code == 204
    assert response.content == b""
    assert (await client.get(f"/api/servers/{server['id']}")).status_code == 404


@pytest.mark.asyncio
async def test_retention_removes_expired_events(client, app, settings):
    server = await create_server(client)
    old_ms = int((datetime.now(timezone.utc) - timedelta(days=40)).timestamp() * 1000)
    await app.state.db.execute(
        "INSERT INTO events (id, server_id, ts_ms, source, classification, action, "
        "source_ip, protocol, raw_log_summary, created_at_ms) VALUES "
        "(?, ?, ?, 'Caddy', 'Allowed connection', 'allowed', '203.0.113.1', 'HTTPS', 'old', ?)",
        ("old-event", server["id"], old_ms, old_ms),
    )
    manager = RetentionManager(app.state.db, settings)
    result = await manager.run_once()
    assert result["age_deleted"] == 1
    assert await app.state.db.scalar("SELECT COUNT(*) FROM events") == 0


def test_websocket_requires_auth_and_matching_origin(settings):
    from fastapi.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect

    from app.main import create_app

    app = create_app(settings)
    with TestClient(app) as test_client:
        with pytest.raises(WebSocketDisconnect):
            with test_client.websocket_connect(
                "/ws/events",
                headers={"origin": "http://testserver"},
            ):
                pass
        with pytest.raises(WebSocketDisconnect):
            with test_client.websocket_connect(
                "/ws/events",
                headers={
                    "origin": "http://evil.example",
                    "authorization": f"Bearer {DASHBOARD_TOKEN}",
                },
            ):
                pass
        with test_client.websocket_connect(
            "/ws/events",
            headers={
                "origin": "http://testserver",
                "authorization": f"Bearer {DASHBOARD_TOKEN}",
            },
        ) as socket:
            socket.send_text("ping")


@pytest.mark.asyncio
async def test_partial_batch_acceptance_and_oversized_event(client):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    future = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    oversized = event_payload(dedupe_key="oversized")
    oversized["raw_log_summary"] = "x" * 300000
    result = await ingest(
        client,
        token,
        [
            event_payload(dedupe_key="valid-partial"),
            event_payload(timestamp=future, dedupe_key="future-partial"),
            oversized,
        ],
    )
    assert result["status"] == 200
    body = result["json"]
    assert body["accepted"] == 1
    assert body["rejected"] == 2
    assert len(body["results"]) == 3
    assert body["results"][0]["status"] == "accepted"
    assert body["results"][1]["status"] == "rejected"
    assert body["results"][2]["status"] == "rejected"
    stored = (await client.get("/api/events?range=24h")).json()
    assert len(stored) == 1
    assert stored[0]["classification"] == "Allowed connection"


@pytest.mark.asyncio
async def test_concurrent_enrollment_is_atomic(client):
    import asyncio

    server = await create_server(client)
    token = server["enrollment"]["token"]
    responses = await asyncio.gather(
        client.post("/api/agent/enroll", json={"enrollment_token": token}),
        client.post("/api/agent/enroll", json={"enrollment_token": token}),
    )
    statuses = sorted(response.status_code for response in responses)
    assert statuses == [200, 401]


@pytest.mark.asyncio
async def test_rate_limiter_expires_and_bounds_identities():
    from app.auth import SlidingWindowLimiter

    limiter = SlidingWindowLimiter(limit=2, window_seconds=1, max_keys=100)
    for index in range(150):
        limiter.allow(f"spoof-{index}")
    assert limiter.tracked_keys <= 100
    assert limiter.allow("fresh-limit-key")[0] is True
    assert limiter.allow("fresh-limit-key")[0] is True
    assert limiter.allow("fresh-limit-key")[0] is False
    import time

    time.sleep(1.05)
    # A new allow triggers periodic cleanup of every expired identity.
    assert limiter.allow("fresh-client")[0] is True
    assert limiter.tracked_keys <= 2


async def mtls_heartbeat(
    client,
    token,
    success: bool,
    rejection: bool,
    missing: bool = False,
    runtime: bool = True,
):
    collectors = {
        "caddy_access": {
            "configured": True,
            "active": True,
            "detail": "",
            "mtls_success_monitoring": success,
            "mtls_missing_monitoring": missing,
        }
    }
    if runtime:
        collectors["caddy_runtime"] = {
            "configured": True,
            "active": True,
            "detail": "",
            "mtls_rejection_monitoring": rejection,
        }
    response = await client.post(
        "/api/agent/heartbeat",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_version": "1.0.0",
            "services": {"caddy": "active"},
            "collectors": collectors,
        },
    )
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_mtls_categories_and_unavailable_state(client):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    await mtls_heartbeat(client, token, success=True, rejection=True)
    categories = [
        "mTLS authentication success",
        "mTLS certificate missing",
        "mTLS certificate invalid",
        "mTLS certificate expired",
        "mTLS certificate revoked",
        "mTLS hostname mismatch",
    ]
    events = []
    for index, classification in enumerate(categories):
        events.append(
            event_payload(
                source="mTLS",
                classification=classification,
                source_ip=f"203.0.113.{100 + index}",
                destination_port=443,
                protocol="TLS",
                auth_method="mtls-cert",
                dedupe_key=f"mtls-{index}",
            )
        )
    assert (await ingest(client, token, events))["json"]["accepted"] == 6
    overview = (await client.get("/api/overview?range=24h")).json()
    assert overview["stats"]["totalRequests"]["label"] == "Observed HTTP Requests"
    assert overview["stats"]["blockedConnections"]["label"] == "Blocked Events"
    assert overview["stats"]["allowedConnections"]["label"] == "Allowed Events"
    assert overview["stats"]["rejectedMtlsConnections"]["value"] == 5
    assert overview["stats"]["successfulMtlsAuthentications"]["value"] == 1
    assert overview["telemetryAvailability"]["mtls"]["available"] is True
    caddy = (await client.get("/api/analytics/caddy?range=24h")).json()
    assert caddy["mtlsMonitoringAvailable"] is True
    assert caddy["mtlsSuccessMonitoringAvailable"] is True
    names = {item["name"] for item in caddy["mtlsCategories"]}
    assert set(categories) == names


@pytest.mark.asyncio
async def test_mtls_unavailable_state_is_distinct_from_zero(client):
    overview = (await client.get("/api/overview?range=24h")).json()
    assert overview["stats"]["rejectedMtlsConnections"]["value"] == 0
    assert overview["telemetryAvailability"]["mtls"]["available"] is False
    assert overview["telemetryAvailability"]["mtls"]["rejection_available"] is False
    caddy = (await client.get("/api/analytics/caddy?range=24h")).json()
    assert caddy["mtlsMonitoringAvailable"] is False


@pytest.mark.asyncio
async def test_mtls_success_and_rejection_monitoring_are_independent(client):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    await mtls_heartbeat(client, token, success=True, rejection=False)
    overview = (await client.get("/api/overview?range=24h")).json()
    availability = overview["telemetryAvailability"]["mtls"]
    assert availability["success_available"] is True
    assert availability["rejection_available"] is False
    assert availability["available"] is True
    assert availability["success_state"] == "active"
    assert availability["rejection_state"] == "disabled"
    caddy = (await client.get("/api/analytics/caddy?range=24h")).json()
    assert caddy["mtlsSuccessMonitoringAvailable"] is True
    assert caddy["mtlsMonitoringAvailable"] is False
    assert caddy["mtlsSuccessState"] == "active"
    assert caddy["mtlsRejectionState"] == "disabled"


@pytest.mark.asyncio
async def test_mtls_states_distinguish_disabled_from_unhealthy_collector(client):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Capability explicitly disabled while the access collector is healthy.
    response = await client.post(
        "/api/agent/heartbeat",
        headers=headers,
        json={
            "agent_version": "1.0.0",
            "services": {"caddy": "active"},
            "collectors": {
                "caddy_access": {
                    "configured": True,
                    "active": True,
                    "mtls_success_monitoring": False,
                }
            },
        },
    )
    assert response.status_code == 200
    availability = (await client.get("/api/overview?range=24h")).json()[
        "telemetryAvailability"
    ]["mtls"]
    assert availability["success_state"] == "disabled"
    assert availability["success_available"] is False
    assert "disabled" in availability["success_detail"]
    assert availability["rejection_state"] == "disabled"

    # Capability enabled but the collector is configured and unhealthy.
    response = await client.post(
        "/api/agent/heartbeat",
        headers=headers,
        json={
            "agent_version": "1.0.0",
            "services": {"caddy": "degraded"},
            "collectors": {
                "caddy_access": {
                    "configured": True,
                    "active": False,
                    "detail": "log file not readable /var/log/caddy/access.json",
                    "mtls_success_monitoring": True,
                }
            },
        },
    )
    assert response.status_code == 200
    availability = (await client.get("/api/overview?range=24h")).json()[
        "telemetryAvailability"
    ]["mtls"]
    assert availability["success_state"] == "unavailable"
    assert availability["success_available"] is False
    assert "not readable" in availability["success_detail"]
    caddy = (await client.get("/api/analytics/caddy?range=24h")).json()
    assert caddy["mtlsSuccessState"] == "unavailable"
    assert caddy["mtlsSuccessMonitoringAvailable"] is False


@pytest.mark.asyncio
async def test_successful_mtls_http_request_remains_in_caddy_totals(client):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    # Production evidence: access success monitoring active, rejection monitoring
    # intentionally disabled, caddy_runtime absent.
    await client.post(
        "/api/agent/heartbeat",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_version": "1.0.0",
            "services": {"caddy": "active"},
            "collectors": {
                "caddy_access": {
                    "configured": True,
                    "active": True,
                    "detail": "",
                    "mtls_success_monitoring": True,
                }
            },
        },
    )
    statuses = [200, 204, 304]
    events = [
        event_payload(
            source="Caddy",
            classification="mTLS authentication success",
            http_status=statuses[index % len(statuses)],
            domain="secure.example.test",
            response_time_ms=42.5,
            auth_method="mtls-cert",
            dedupe_key=f"mtls-success-http-{index}",
        )
        for index in range(412)
    ]
    for start in range(0, len(events), 25):
        batch = events[start : start + 25]
        assert (await ingest(client, token, batch))["json"]["accepted"] == len(batch)
    overview = (await client.get("/api/overview?range=24h")).json()
    assert overview["stats"]["totalRequests"]["value"] == 412
    assert overview["stats"]["successfulMtlsAuthentications"]["value"] == 412
    assert overview["stats"]["rejectedMtlsConnections"]["value"] == 0
    availability = overview["telemetryAvailability"]["mtls"]
    assert availability["success_state"] == "active"
    assert availability["rejection_state"] == "disabled"
    assert availability["success_available"] is True
    assert availability["rejection_available"] is False
    # The metric respects the server filter.
    selected = (
        await client.get(f"/api/overview?range=24h&server_id={server['id']}")
    ).json()
    assert selected["stats"]["successfulMtlsAuthentications"]["value"] == 412
    excluded = (
        await client.get("/api/overview?range=24h&server_id=nonexistent")
    ).json()
    assert excluded["stats"]["successfulMtlsAuthentications"]["value"] == 0
    caddy = (await client.get("/api/analytics/caddy?range=24h")).json()
    assert caddy["summary"]["totalRequests"] == 412
    assert caddy["summary"]["successfulMtlsAuthentications"] == 412
    assert caddy["summary"]["avgResponseTimeMs"] == 42.5
    assert caddy["topDomains"][0]["domain"] == "secure.example.test"
    assert caddy["statusCodes"][0]["value"] > 0
    assert caddy["mtlsMonitoringAvailable"] is False
    assert caddy["mtlsSuccessMonitoringAvailable"] is True
    assert caddy["mtlsSuccessState"] == "active"
    assert caddy["mtlsRejectionState"] == "disabled"
    assert {item["name"] for item in caddy["mtlsCategories"]} == {"mTLS authentication success"}
    caddy_other = (
        await client.get("/api/analytics/caddy?range=24h&server_id=nonexistent")
    ).json()
    assert caddy_other["summary"]["successfulMtlsAuthentications"] == 0


@pytest.mark.asyncio
async def test_missing_client_certificate_monitoring_and_counting(client, app):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    await mtls_heartbeat(
        client, token, success=True, rejection=False, missing=True, runtime=False
    )

    events = []
    for index in range(5):
        events.append(
            event_payload(
                classification="mTLS missing client certificate",
                action="allowed",  # server must force this to blocked
                http_status=0,
                dedupe_key=f"missing-cert-{index}",
            )
        )
    for index in range(3):
        events.append(
            event_payload(
                classification="mTLS authentication success",
                auth_method="mtls-cert",
                auth_outcome="success",
                http_status=200,
                dedupe_key=f"success-cert-{index}",
            )
        )
    # Ordinary aborted requests and generic TLS errors are not missing certs.
    events.append(
        event_payload(
            classification="Unknown activity",
            http_status=0,
            dedupe_key="ordinary-abort",
        )
    )
    events.append(
        event_payload(
            classification="TLS handshake failure",
            source="mTLS",
            protocol="TLS",
            auth_method=None,
            auth_outcome=None,
            dedupe_key="generic-tls",
        )
    )
    assert (await ingest(client, token, events))["json"]["accepted"] == len(events)

    server_row = await app.state.db.fetchone(
        "SELECT collector_status FROM servers WHERE id=?", (server["id"],)
    )
    persisted = json.loads(server_row["collector_status"])
    assert persisted["caddy_access"]["mtlsMissingMonitoring"] is True
    assert "caddy_runtime" not in persisted

    stored = await app.state.db.fetchall(
        "SELECT source, action, auth_method, auth_outcome, policy_reason, http_status "
        "FROM events WHERE classification=?",
        ("mTLS missing client certificate",),
    )
    assert len(stored) == 5
    for row in stored:
        assert row["source"] == "Caddy"
        assert row["action"] == "blocked"
        assert row["auth_method"] == "mtls-cert"
        assert row["auth_outcome"] == "failure"
        assert row["policy_reason"] == "missing_client_certificate"
        assert row["http_status"] == 0

    overview = (await client.get("/api/overview?range=24h")).json()
    assert overview["stats"]["totalRequests"]["value"] == 9
    assert overview["stats"]["missingClientCertificates"]["value"] == 5
    assert overview["stats"]["successfulMtlsAuthentications"]["value"] == 3
    assert overview["stats"]["missingClientCertificates"]["label"] == "Missing Client Certificate"
    availability = overview["telemetryAvailability"]["mtls"]
    assert availability["missing_available"] is True
    assert availability["success_available"] is True
    assert availability["rejection_available"] is False
    assert availability["missing_state"] == "active"
    assert availability["success_state"] == "active"
    assert availability["rejection_state"] == "disabled"

    caddy = (await client.get("/api/analytics/caddy?range=24h")).json()
    assert caddy["summary"]["missingClientCertificates"] == 5
    assert caddy["summary"]["successfulMtlsAuthentications"] == 3
    assert caddy["mtlsMissingMonitoringAvailable"] is True
    assert caddy["mtlsMissingState"] == "active"
    assert caddy["mtlsRejectionState"] == "disabled"
    categories = {item["name"]: item["value"] for item in caddy["mtlsCategories"]}
    assert categories["mTLS missing client certificate"] == 5

    selected = (
        await client.get(f"/api/overview?range=24h&server_id={server['id']}")
    ).json()
    assert selected["stats"]["missingClientCertificates"]["value"] == 5
    assert selected["telemetryAvailability"]["mtls"]["missing_state"] == "active"
    excluded = (
        await client.get("/api/overview?range=24h&server_id=nonexistent")
    ).json()
    assert excluded["stats"]["missingClientCertificates"]["value"] == 0
    assert excluded["telemetryAvailability"]["mtls"]["missing_available"] is False


@pytest.mark.asyncio
async def test_missing_certificate_monitoring_is_independent_of_runtime(client):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    await mtls_heartbeat(
        client, token, success=False, rejection=False, missing=True, runtime=False
    )
    overview = (await client.get("/api/overview?range=24h")).json()
    availability = overview["telemetryAvailability"]["mtls"]
    assert availability["missing_available"] is True
    assert availability["missing_state"] == "active"
    assert availability["success_available"] is False
    assert availability["success_state"] == "disabled"
    assert availability["rejection_available"] is False
    assert availability["rejection_state"] == "disabled"
    caddy = (await client.get("/api/analytics/caddy?range=24h")).json()
    assert caddy["mtlsMissingMonitoringAvailable"] is True
    assert caddy["mtlsSuccessMonitoringAvailable"] is False
    assert caddy["mtlsSuccessState"] == "disabled"
    assert caddy["mtlsMissingState"] == "active"


@pytest.mark.asyncio
async def test_stale_heartbeat_makes_missing_monitoring_unavailable(client, app):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    await mtls_heartbeat(client, token, success=True, rejection=True, missing=True)
    stale = 1
    await app.state.db.execute(
        "UPDATE servers SET last_heartbeat_ms=? WHERE id=?", (stale, server["id"])
    )
    overview = (await client.get("/api/overview?range=24h")).json()
    availability = overview["telemetryAvailability"]["mtls"]
    assert availability["missing_available"] is False
    assert availability["missing_state"] == "unavailable"
    assert "stale" in availability["missing_detail"]
    assert availability["success_available"] is False
    assert availability["rejection_available"] is False


@pytest.mark.asyncio
async def test_thousands_of_ordinary_caddy_events_do_not_enable_mtls(client):
    server = await create_server(client)
    token = (await enroll(client, server))["agent_token"]
    await mtls_heartbeat(client, token, success=False, rejection=False)
    events = [
        event_payload(
            classification="Allowed connection",
            source_ip=f"203.0.113.{(index % 200) + 1}",
            dedupe_key=f"ordinary-{index}",
        )
        for index in range(2000)
    ]
    for start in range(0, len(events), 25):
        batch = events[start : start + 25]
        result = await ingest(client, token, batch)
        assert result["status"] == 200
        assert result["json"]["accepted"] == len(batch)
    overview = (await client.get("/api/overview?range=24h")).json()
    assert overview["telemetry"]["Caddy"] == 2000
    assert overview["telemetryAvailability"]["mtls"]["available"] is False
    caddy = (await client.get("/api/analytics/caddy?range=24h")).json()
    assert caddy["summary"]["totalRequests"] == 2000
    assert caddy["mtlsMonitoringAvailable"] is False
