"""Row-to-API serializers matching the existing frontend TypeScript contract."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional

from .database import now_ms


def iso_from_ms(value: Optional[int]) -> str:
    if not value:
        return ""
    return datetime.fromtimestamp(value / 1000, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def row_value(row: Mapping[str, Any], key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError):
        return default


def server_health(
    last_heartbeat_ms: Optional[int], online_seconds: int, degraded_seconds: int
) -> tuple[str, str]:
    if not last_heartbeat_ms:
        return "offline", "disconnected"
    age = (now_ms() - int(last_heartbeat_ms)) / 1000.0
    if age <= online_seconds:
        return "online", "connected"
    if age <= degraded_seconds:
        return "degraded", "reconnecting"
    return "offline", "disconnected"


def server_to_api(
    row: Mapping[str, Any],
    settings: Any,
    incoming_24h: int = 0,
    blocked_24h: int = 0,
) -> Dict[str, Any]:
    status, agent_status = server_health(
        row_value(row, "last_heartbeat_ms"),
        settings.heartbeat_online_seconds,
        settings.heartbeat_degraded_seconds,
    )
    return {
        "id": row_value(row, "id", ""),
        "name": row_value(row, "name", ""),
        "hostname": row_value(row, "hostname", ""),
        "ipAddress": row_value(row, "ip_address", ""),
        "countryCode": row_value(row, "country_code", ""),
        "countryName": row_value(row, "country_name", ""),
        "city": row_value(row, "city", ""),
        "latitude": row_value(row, "latitude", 0.0),
        "longitude": row_value(row, "longitude", 0.0),
        "status": status,
        "agentStatus": agent_status,
        "agentVersion": row_value(row, "agent_version", ""),
        "lastHeartbeat": iso_from_ms(row_value(row, "last_heartbeat_ms")),
        "agentHealth": {
            "queueDepth": int(row_value(row, "queue_depth", 0) or 0),
            "droppedEvents": int(row_value(row, "dropped_events", 0) or 0),
            "rejectedEvents": int(row_value(row, "rejected_events", 0) or 0),
            "deliveryFailures": int(row_value(row, "delivery_failures", 0) or 0),
            "lastDelivery": iso_from_ms(row_value(row, "last_delivery_ms")),
            "collectors": _json_object(row_value(row, "collector_status", "{}")),
        },
        "cpuUsage": round(float(row_value(row, "cpu_usage", 0.0) or 0.0), 1),
        "ramUsage": round(float(row_value(row, "ram_usage", 0.0) or 0.0), 1),
        "diskUsage": round(float(row_value(row, "disk_usage", 0.0) or 0.0), 1),
        "uptimeSeconds": int(row_value(row, "uptime_seconds", 0) or 0),
        "incomingTraffic24h": int(incoming_24h),
        "blockedConnections24h": int(blocked_24h),
        "services": {
            "caddy": row_value(row, "caddy_status", "inactive"),
            "firewall": row_value(row, "firewall_status", "inactive"),
            "firewallBackend": row_value(row, "firewall_backend", "nftables"),
            "sshMonitor": row_value(row, "ssh_status", "inactive"),
            "mtlsEnabled": bool(row_value(row, "mtls_enabled", 0)),
        },
        "os": row_value(row, "os", ""),
        "kernel": row_value(row, "kernel", ""),
    }


def _json_object(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return value
    try:
        parsed = json.loads(value or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


def event_to_api(row: Mapping[str, Any], server: Mapping[str, Any]) -> Dict[str, Any]:
    country_code = row_value(row, "country_code", "") or "XX"
    latitude = row_value(row, "latitude")
    longitude = row_value(row, "longitude")
    has_location = (
        country_code != "XX"
        and latitude is not None
        and longitude is not None
        and not (float(latitude) == 0.0 and float(longitude) == 0.0)
    )
    return {
        "id": row_value(row, "id", ""),
        "timestamp": iso_from_ms(row_value(row, "ts_ms")),
        "sourceIp": row_value(row, "source_ip", ""),
        "sourcePort": row_value(row, "source_port"),
        "destinationIp": row_value(row, "destination_ip") or None,
        "geo": {
            "countryCode": country_code,
            "isoNumeric": row_value(row, "iso_numeric", ""),
            "countryName": row_value(row, "country_name", "Unknown"),
            "city": row_value(row, "city", "Unknown"),
            "latitude": float(latitude) if latitude is not None else 0.0,
            "longitude": float(longitude) if longitude is not None else 0.0,
            "isApproximate": True,
            "hasLocation": bool(has_location),
        },
        "asn": row_value(row, "asn", ""),
        "isp": row_value(row, "isp", ""),
        "organization": row_value(row, "organization", ""),
        "vpsId": row_value(row, "server_id", row_value(server, "id", "")),
        "vpsName": row_value(server, "name", ""),
        "vpsLocation": {
            "countryCode": row_value(server, "country_code", ""),
            "city": row_value(server, "city", ""),
            "latitude": float(row_value(server, "latitude", 0.0) or 0.0),
            "longitude": float(row_value(server, "longitude", 0.0) or 0.0),
        },
        "destinationPort": int(row_value(row, "destination_port", 0) or 0),
        "protocol": row_value(row, "protocol", "TCP"),
        "source": row_value(row, "source", "Unknown"),
        "classification": row_value(row, "classification", "Unknown activity"),
        "action": row_value(row, "action", "info"),
        "domain": row_value(row, "domain") or None,
        "httpMethod": row_value(row, "http_method") or None,
        "httpPath": row_value(row, "http_path") or None,
        "httpStatus": row_value(row, "http_status"),
        "responseTimeMs": row_value(row, "response_time_ms"),
        "username": row_value(row, "username") or None,
        "authMethod": row_value(row, "auth_method") or None,
        "firewallEngine": row_value(row, "firewall_engine") or None,
        "networkInterface": row_value(row, "network_interface") or None,
        "policyReason": row_value(row, "policy_reason") or None,
        "ruleId": row_value(row, "rule_id") or None,
        "userAgent": row_value(row, "user_agent") or None,
        "rawLogSummary": row_value(row, "raw_log_summary", ""),
    }
