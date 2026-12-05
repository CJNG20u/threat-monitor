"""Database-backed analytics for every existing frontend view.

All values originate from stored telemetry.  Empty databases produce valid
empty/zero responses; no historical values, reputation scores or incidents are
invented.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .database import Database, now_ms
from .geoip import GeoIPService
from .ranges import (
    TimeWindow,
    bucket_labels,
    bucket_timestamps,
    server_filter,
)
from .serializers import event_to_api, iso_from_ms, server_to_api

CLASSIFICATION_COLORS = {
    "Firewall blocked connection": "#ef4444",
    "SSH authentication failure": "#f97316",
    "mTLS rejection": "#e11d48",
    "mTLS authentication success": "#10b981",
    "mTLS certificate missing": "#ef4444",
    "mTLS missing client certificate": "#e11d48",
    "mTLS certificate invalid": "#dc2626",
    "mTLS certificate expired": "#b91c1c",
    "mTLS certificate revoked": "#7f1d1d",
    "mTLS hostname mismatch": "#f97316",
    "Country restriction": "#a855f7",
    "Suspicious HTTP request": "#f59e0b",
    "Possible port scan": "#38bdf8",
    "Rate limit exceeded": "#f97316",
    "Allowed connection": "#10b981",
    "Successful authentication": "#10b981",
    "Fail2Ban ban": "#ef4444",
    "Fail2Ban unban": "#22d3ee",
    "TLS handshake failure": "#94a3b8",
    "HTTP authentication failure": "#f97316",
    "HTTP request denied": "#ef4444",
    "Reverse proxy failure": "#f97316",
    "Unknown activity": "#64748b",
}

PORT_SERVICES = {
    22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    587: "Submission", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP Alt", 8443: "HTTPS Alt", 51820: "WireGuard", 9200: "Elasticsearch",
}


def _where(window: TimeWindow, server_id: Optional[str]) -> Tuple[str, List[Any]]:
    clause, params = server_filter(server_id)
    return f"ts_ms >= ? AND ts_ms < ?{clause}", [window.start_ms, window.end_ms, *params]


def _prev_where(window: TimeWindow, server_id: Optional[str]) -> Tuple[str, List[Any]]:
    clause, params = server_filter(server_id)
    return (
        f"ts_ms >= ? AND ts_ms < ?{clause}",
        [window.previous_start_ms, window.previous_end_ms, *params],
    )


def _change(current: float, previous: float) -> float:
    if previous <= 0:
        return 0.0
    return round(((current - previous) / previous) * 100.0, 1)


def _share(value: float, total: float) -> float:
    if total <= 0:
        return 0.0
    return round((value / total) * 100.0, 1)


async def _summary_counts(
    db: Database, window: TimeWindow, server_id: Optional[str], previous: bool = False
) -> Dict[str, Any]:
    where, params = _prev_where(window, server_id) if previous else _where(window, server_id)
    row = await db.fetchone(
        f"""
        SELECT
          COUNT(*) AS total_events,
          COALESCE(SUM(CASE WHEN source = 'Caddy' THEN 1 ELSE 0 END), 0) AS total_requests,
          COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS blocked,
          COALESCE(SUM(CASE WHEN action = 'suspicious' THEN 1 ELSE 0 END), 0) AS suspicious,
          COALESCE(SUM(CASE WHEN action = 'allowed' THEN 1 ELSE 0 END), 0) AS allowed,
          COUNT(DISTINCT source_ip) AS unique_ips,
          COUNT(DISTINCT CASE WHEN country_code != 'XX' THEN country_code END) AS countries,
          COALESCE(SUM(CASE WHEN classification = 'SSH authentication failure' THEN 1 ELSE 0 END), 0) AS ssh_failed,
          COALESCE(SUM(CASE WHEN classification LIKE 'mTLS %' AND action = 'blocked' THEN 1 ELSE 0 END), 0) AS mtls_rejected,
          COALESCE(SUM(CASE WHEN classification = 'mTLS missing client certificate' THEN 1 ELSE 0 END), 0) AS mtls_missing,
          COALESCE(SUM(CASE WHEN classification = 'mTLS authentication success' OR (auth_method = 'mtls-cert' AND auth_outcome = 'success') THEN 1 ELSE 0 END), 0) AS mtls_success,
          COALESCE(SUM(CASE WHEN source = 'Caddy' AND (auth_outcome IN ('failure','denied') OR http_status = 401) THEN 1 ELSE 0 END), 0) AS http_auth_failed
        FROM events WHERE {where}
        """,
        params,
    )
    return dict(row) if row else {}


async def _bucket_series(
    db: Database, window: TimeWindow, server_id: Optional[str]
) -> List[Dict[str, Any]]:
    where, params = _where(window, server_id)
    rows = await db.fetchall(
        f"""
        SELECT
          CAST((ts_ms - ?) / ? AS INTEGER) AS bucket,
          COUNT(*) AS total,
          COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS blocked,
          COALESCE(SUM(CASE WHEN action = 'suspicious' THEN 1 ELSE 0 END), 0) AS suspicious,
          COALESCE(SUM(CASE WHEN action = 'allowed' THEN 1 ELSE 0 END), 0) AS allowed,
          COALESCE(SUM(CASE WHEN source = 'Caddy' THEN 1 ELSE 0 END), 0) AS caddy,
          COALESCE(SUM(CASE WHEN classification = 'SSH authentication failure' THEN 1 ELSE 0 END), 0) AS ssh_failed,
          COALESCE(SUM(CASE WHEN classification LIKE 'mTLS %' AND action = 'blocked' THEN 1 ELSE 0 END), 0) AS mtls_rejected,
          COALESCE(SUM(CASE WHEN classification = 'mTLS missing client certificate' THEN 1 ELSE 0 END), 0) AS mtls_missing,
          COALESCE(SUM(CASE WHEN classification = 'mTLS authentication success' OR (auth_method = 'mtls-cert' AND auth_outcome = 'success') THEN 1 ELSE 0 END), 0) AS mtls_success,
          COALESCE(SUM(CASE WHEN source = 'Caddy' AND (auth_outcome IN ('failure','denied') OR http_status = 401) THEN 1 ELSE 0 END), 0) AS http_auth_failed,
          COUNT(DISTINCT source_ip) AS unique_ips,
          COUNT(DISTINCT CASE WHEN country_code != 'XX' THEN country_code END) AS countries
        FROM events WHERE {where}
        GROUP BY bucket ORDER BY bucket
        """,
        [window.start_ms, window.bucket_ms, *params],
    )
    labels = bucket_labels(window)
    result = [
        {
            "bucket": index,
            "label": labels[index],
            "timestamp": bucket_timestamps(window)[index].isoformat().replace("+00:00", "Z"),
            "total": 0,
            "blocked": 0,
            "suspicious": 0,
            "allowed": 0,
            "caddy": 0,
            "ssh_failed": 0,
            "mtls_rejected": 0,
            "mtls_missing": 0,
            "mtls_success": 0,
            "http_auth_failed": 0,
            "unique_ips": 0,
            "countries": 0,
        }
        for index in range(window.bucket_count)
    ]
    for row in rows:
        index = int(row["bucket"] or 0)
        if 0 <= index < len(result):
            for key in (
                "total", "blocked", "suspicious", "allowed", "caddy", "ssh_failed",
                "mtls_rejected", "mtls_missing", "mtls_success", "http_auth_failed", "unique_ips", "countries",
            ):
                result[index][key] = int(row[key] or 0)
    return result


def _collector_flag(item: Any, *names: str) -> bool:
    if not isinstance(item, dict):
        return False
    for name in names:
        if bool(item.get(name)):
            return True
    return False


async def _mtls_availability(
    db: Database, server_id: str = "all", online_seconds: int = 90
) -> Dict[str, Any]:
    """Return explicit per-server mTLS instrumentation availability.

    Ordinary Caddy HTTP events, generic collector health and stored events are
    not proof that mTLS instrumentation exists. Availability requires an active,
    fresh Caddy collector that explicitly reports the corresponding capability.
    Success, missing-certificate and rejection monitoring are independent and
    are also distinguished from a collector that is configured but unhealthy.

    Both camelCase (current API serialization) and snake_case (older persisted
    agent payloads) capability keys are accepted for historical compatibility.
    Missing-certificate monitoring is reported by the access collector so it
    does not require Caddy runtime logging.
    """
    clause = ""
    params: List[Any] = []
    if server_id and server_id != "all":
        clause = " WHERE id=?"
        params.append(server_id)
    rows = await db.fetchall(
        f"SELECT id, collector_status, last_heartbeat_ms FROM servers{clause} ORDER BY name",
        tuple(params),
    )
    now = now_ms()
    max_age_ms = max(1, int(online_seconds)) * 1000
    success_servers: List[str] = []
    missing_servers: List[str] = []
    rejection_servers: List[str] = []
    success_configured = False
    missing_configured = False
    rejection_configured = False
    success_inactive = False
    missing_inactive = False
    rejection_inactive = False
    success_capability_disabled = False
    missing_capability_disabled = False
    rejection_capability_disabled = False
    details: List[str] = []

    for row in rows:
        try:
            statuses = json.loads(row["collector_status"] or "{}")
        except (TypeError, ValueError):
            statuses = {}
        if not isinstance(statuses, dict):
            continue
        last_heartbeat = row["last_heartbeat_ms"]
        fresh = (
            last_heartbeat is not None
            and now - int(last_heartbeat) <= max_age_ms
        )
        access = statuses.get("caddy_access")
        runtime = statuses.get("caddy_runtime")

        access_configured = bool(
            isinstance(access, dict)
            and (access.get("configured") or access.get("enabled"))
        )
        access_active = bool(isinstance(access, dict) and access.get("active"))
        access_success = _collector_flag(
            access, "mtlsSuccessMonitoring", "mtls_success_monitoring"
        )
        access_missing = _collector_flag(
            access, "mtlsMissingMonitoring", "mtls_missing_monitoring"
        )
        if access_configured:
            success_configured = True
            missing_configured = True
            if not fresh:
                success_inactive = True
                missing_inactive = True
                details.append("server agent heartbeat is stale")
            else:
                if access_active and access_success:
                    success_servers.append(str(row["id"]))
                elif not access_active:
                    success_inactive = True
                    details.append(
                        str(access.get("detail") or "Caddy access collector inactive")
                    )
                else:
                    success_capability_disabled = True

                if access_active and access_missing:
                    missing_servers.append(str(row["id"]))
                elif not access_active:
                    missing_inactive = True
                    details.append(
                        str(access.get("detail") or "Caddy access collector inactive")
                    )
                else:
                    missing_capability_disabled = True

        runtime_configured = bool(
            isinstance(runtime, dict)
            and (runtime.get("configured") or runtime.get("enabled"))
        )
        runtime_active = bool(isinstance(runtime, dict) and runtime.get("active"))
        runtime_rejection = _collector_flag(
            runtime, "mtlsRejectionMonitoring", "mtls_rejection_monitoring"
        )
        if runtime_configured:
            rejection_configured = True
            if not fresh:
                rejection_inactive = True
                details.append("server agent heartbeat is stale")
            elif runtime_active and runtime_rejection:
                rejection_servers.append(str(row["id"]))
            elif not runtime_active:
                rejection_inactive = True
                details.append(
                    str(runtime.get("detail") or "Caddy runtime collector inactive")
                )
            else:
                rejection_capability_disabled = True

    def _state(available: bool, inactive: bool) -> str:
        if available:
            return "active"
        return "unavailable" if inactive else "disabled"

    success_available = bool(success_servers)
    missing_available = bool(missing_servers)
    rejection_available = bool(rejection_servers)
    success_state = _state(success_available, success_inactive)
    missing_state = _state(missing_available, missing_inactive)
    rejection_state = _state(rejection_available, rejection_inactive)
    shared_detail = "; ".join(sorted(set(details)))[:300]

    if success_state == "disabled" and not success_capability_disabled and not success_configured:
        success_detail = "Caddy access collector is not configured"
    elif success_state == "disabled":
        success_detail = "mTLS success monitoring capability is disabled"
    elif success_state == "unavailable":
        success_detail = shared_detail or "Caddy access collector is unavailable"
    else:
        success_detail = ""

    if missing_state == "disabled" and not missing_capability_disabled and not missing_configured:
        missing_detail = "Caddy access collector is not configured"
    elif missing_state == "disabled":
        missing_detail = "mTLS missing-certificate monitoring capability is disabled"
    elif missing_state == "unavailable":
        missing_detail = shared_detail or "Caddy access collector is unavailable"
    else:
        missing_detail = ""

    if rejection_state == "disabled" and not rejection_capability_disabled and not rejection_configured:
        rejection_detail = "Caddy runtime collector is not configured"
    elif rejection_state == "disabled":
        rejection_detail = "mTLS rejection monitoring capability is disabled"
    elif rejection_state == "unavailable":
        rejection_detail = shared_detail or "Caddy runtime collector is unavailable"
    else:
        rejection_detail = ""

    available = success_available or missing_available or rejection_available
    detail = ""
    if not available:
        detail = success_detail if success_state == "unavailable" else missing_detail
        if not detail:
            detail = rejection_detail
        if not detail:
            detail = "No explicit active mTLS success, missing-certificate or rejection instrumentation"
    return {
        "available": available,
        "success_available": success_available,
        "missing_available": missing_available,
        "rejection_available": rejection_available,
        "success_state": success_state,
        "missing_state": missing_state,
        "rejection_state": rejection_state,
        "success_configured": success_configured,
        "missing_configured": missing_configured,
        "rejection_configured": rejection_configured,
        "configured": success_configured or missing_configured or rejection_configured,
        "success_servers": success_servers,
        "missing_servers": missing_servers,
        "rejection_servers": rejection_servers,
        "success_detail": success_detail,
        "missing_detail": missing_detail,
        "rejection_detail": rejection_detail,
        "detail": detail,
    }


async def overview(
    db: Database, settings: Any, server_id: Optional[str], window: TimeWindow
) -> Dict[str, Any]:
    current, previous, series = await asyncio.gather(
        _summary_counts(db, window, server_id),
        _summary_counts(db, window, server_id, previous=True),
        _bucket_series(db, window, server_id),
    )
    servers = await db.fetchall("SELECT * FROM servers ORDER BY name")
    if server_id and server_id != "all":
        servers = [row for row in servers if row["id"] == server_id]
    total_servers = len(servers)
    online = sum(
        1
        for row in servers
        if server_to_api(row, settings)["status"] == "online"
    )

    top_countries = await _top_countries(db, window, server_id)
    top_ports = await _top_ports(db, window, server_id)
    top_source_ips = await _top_source_ips(db, window, server_id)
    top_vps = await _top_vps(db, window, server_id, servers)
    top_domains = await _top_domains(db, window, server_id)
    status_dist = await _http_status_distribution(db, window, server_id)
    categories = await _event_categories(db, window, server_id)
    top_isps = await _top_isps(db, window, server_id)
    source_where, source_params = _where(window, server_id)
    source_rows = await db.fetchall(
        f"SELECT source, COUNT(*) AS c FROM events WHERE {source_where} GROUP BY source",
        source_params,
    )
    telemetry = {row["source"]: int(row["c"] or 0) for row in source_rows}
    mtls_availability = await _mtls_availability(
        db, server_id or "all", int(getattr(settings, "heartbeat_online_seconds", 90))
    )

    def metric(
        metric_id: str,
        label: str,
        value: int,
        previous_value: int,
        trend: Iterable[int],
        sentiment: str,
        unit: Optional[str] = None,
        change_percent: Optional[float] = None,
    ) -> Dict[str, Any]:
        trend_list = [int(v) for v in trend]
        if not trend_list:
            trend_list = [0] * min(12, window.bucket_count)
        return {
            "id": metric_id,
            "label": label,
            "value": int(value),
            "previousValue": int(previous_value),
            "changePercent": _change(value, previous_value) if change_percent is None else change_percent,
            "unit": unit,
            "trend": trend_list,
            "sentiment": sentiment,
        }

    traffic_series = [
        {
            "label": bucket["label"],
            "timestamp": bucket["timestamp"],
            "total": bucket["total"],
            "allowed": bucket["allowed"],
            "blocked": bucket["blocked"],
            "suspicious": bucket["suspicious"],
        }
        for bucket in series
    ] or []

    stats = {
        "totalRequests": metric(
            "totalRequests", "Observed HTTP Requests", current.get("total_requests", 0),
            previous.get("total_requests", 0), [b["caddy"] for b in series], "neutral",
        ),
        "blockedConnections": metric(
            "blockedConnections", "Blocked Events", current.get("blocked", 0),
            previous.get("blocked", 0), [b["blocked"] for b in series], "danger",
        ),
        "allowedConnections": metric(
            "allowedConnections", "Allowed Events", current.get("allowed", 0),
            previous.get("allowed", 0), [b["allowed"] for b in series], "positive",
        ),
        "uniqueSourceIps": metric(
            "uniqueSourceIps", "Unique Source IPs", current.get("unique_ips", 0),
            previous.get("unique_ips", 0), [b["unique_ips"] for b in series], "neutral",
        ),
        "countriesDetected": metric(
            "countriesDetected", "Countries Detected", current.get("countries", 0),
            previous.get("countries", 0), [b["countries"] for b in series], "neutral",
        ),
        "failedAuthAttempts": metric(
            "failedAuthAttempts", "Failed Auth Attempts",
            int(current.get("ssh_failed", 0)) + int(current.get("http_auth_failed", 0)),
            int(previous.get("ssh_failed", 0)) + int(previous.get("http_auth_failed", 0)),
            [b["ssh_failed"] + b["http_auth_failed"] for b in series], "warning",
        ),
        "successfulMtlsAuthentications": metric(
            "successfulMtlsAuthentications", "Successful mTLS Authentications",
            current.get("mtls_success", 0), previous.get("mtls_success", 0),
            [b["mtls_success"] for b in series], "positive",
        ),
        "missingClientCertificates": metric(
            "missingClientCertificates", "Missing Client Certificate",
            current.get("mtls_missing", 0), previous.get("mtls_missing", 0),
            [b["mtls_missing"] for b in series], "danger",
        ),
        "rejectedMtlsConnections": metric(
            "rejectedMtlsConnections", "Rejected mTLS Handshakes",
            current.get("mtls_rejected", 0), previous.get("mtls_rejected", 0),
            [b["mtls_rejected"] for b in series], "danger",
        ),
        "onlineVpsServers": metric(
            "onlineVpsServers", "Online VPS Servers", online, total_servers,
            [online] * len(series), "positive" if online == total_servers else "warning",
            unit=f"/ {total_servers}",
            change_percent=round((online / total_servers) * 100) if total_servers else 0,
        ),
    }

    return {
        "generatedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "stats": stats,
        "topCountries": top_countries,
        "topPorts": top_ports,
        "topSourceIps": top_source_ips,
        "topVpsTargets": top_vps,
        "topDomains": top_domains,
        "trafficSeries": traffic_series,
        "httpStatusDistribution": status_dist,
        "authFailureTrend": [
            {
                "label": b["label"],
                "sshFailed": b["ssh_failed"],
                "mtlsRejected": b["mtls_rejected"],
                "httpAuthFailed": b["http_auth_failed"],
            }
            for b in series
        ],
        "eventCategories": categories,
        "topIsps": top_isps,
        "telemetry": telemetry,
        "telemetryAvailability": {"mtls": mtls_availability},
    }


async def _top_countries(
    db: Database, window: TimeWindow, server_id: Optional[str]
) -> List[Dict[str, Any]]:
    where, params = _where(window, server_id)
    rows = await db.fetchall(
        f"""
        SELECT country_code, country_name, iso_numeric,
               COUNT(*) AS total_events,
               SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked,
               SUM(CASE WHEN action='suspicious' THEN 1 ELSE 0 END) AS suspicious,
               SUM(CASE WHEN action='allowed' THEN 1 ELSE 0 END) AS allowed,
               AVG(CASE WHEN latitude IS NOT NULL AND latitude != 0 THEN latitude END) AS latitude,
               AVG(CASE WHEN longitude IS NOT NULL AND longitude != 0 THEN longitude END) AS longitude,
               MAX(ts_ms) AS last_ms
        FROM events
        WHERE {where} AND country_code != 'XX'
        GROUP BY country_code
        ORDER BY total_events DESC
        LIMIT 12
        """,
        params,
    )
    total = sum(int(row["total_events"] or 0) for row in rows)
    result: List[Dict[str, Any]] = []
    for row in rows:
        cc = row["country_code"]
        city_row = await db.fetchone(
            f"SELECT city FROM events WHERE {where} AND country_code = ? AND city != 'Unknown' "
            "GROUP BY city ORDER BY COUNT(*) DESC LIMIT 1",
            [*params, cc],
        )
        ip_row = await db.fetchone(
            f"SELECT source_ip FROM events WHERE {where} AND country_code = ? "
            "GROUP BY source_ip ORDER BY COUNT(*) DESC LIMIT 1",
            [*params, cc],
        )
        asn_row = await db.fetchone(
            f"SELECT asn, isp FROM events WHERE {where} AND country_code = ? AND asn != '' "
            "GROUP BY asn ORDER BY COUNT(*) DESC LIMIT 1",
            [*params, cc],
        )
        class_row = await db.fetchone(
            f"SELECT classification FROM events WHERE {where} AND country_code = ? "
            "GROUP BY classification ORDER BY COUNT(*) DESC LIMIT 1",
            [*params, cc],
        )
        port_rows = await db.fetchall(
            f"SELECT destination_port FROM events WHERE {where} AND country_code = ? "
            "AND destination_port IS NOT NULL GROUP BY destination_port "
            "ORDER BY COUNT(*) DESC LIMIT 5",
            [*params, cc],
        )
        vps_row = await db.fetchone(
            f"SELECT s.name FROM events e JOIN servers s ON s.id = e.server_id "
            f"WHERE e.ts_ms >= ? AND e.ts_ms < ? AND e.country_code = ?"
            + (f" AND e.server_id = ?" if server_id and server_id != 'all' else "")
            + " GROUP BY s.name ORDER BY COUNT(*) DESC LIMIT 1",
            [window.start_ms, window.end_ms, cc]
            + ([server_id] if server_id and server_id != "all" else []),
        )
        result.append(
            {
                "countryCode": cc,
                "isoNumeric": row["iso_numeric"] or "",
                "countryName": row["country_name"] or cc,
                "totalEvents": int(row["total_events"] or 0),
                "blocked": int(row["blocked"] or 0),
                "suspicious": int(row["suspicious"] or 0),
                "allowed": int(row["allowed"] or 0),
                "sharePercent": _share(int(row["total_events"] or 0), total),
                "latitude": float(row["latitude"]) if row["latitude"] is not None else 0.0,
                "longitude": float(row["longitude"]) if row["longitude"] is not None else 0.0,
                "topCity": city_row["city"] if city_row else "Unknown",
                "topIp": ip_row["source_ip"] if ip_row else "",
                "topAsn": asn_row["asn"] if asn_row else "",
                "topIsp": asn_row["isp"] if asn_row else "",
                "targetedPorts": [int(p["destination_port"]) for p in port_rows],
                "targetedVps": vps_row["name"] if vps_row else "",
                "lastObserved": iso_from_ms(row["last_ms"]),
                "primaryClassification": class_row["classification"] if class_row else "Unknown activity",
            }
        )
    return result


async def _top_ports(
    db: Database,
    window: TimeWindow,
    server_id: Optional[str],
    limit: int = 10,
    sources: Optional[Tuple[str, ...]] = None,
) -> List[Dict[str, Any]]:
    where, params = _where(window, server_id)
    if sources:
        marks = ", ".join("?" for _ in sources)
        where += f" AND source IN ({marks})"
        params.extend(sources)
    rows = await db.fetchall(
        f"""
        SELECT destination_port, protocol, COUNT(*) AS events,
               SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked,
               SUM(CASE WHEN action='allowed' THEN 1 ELSE 0 END) AS allowed
        FROM events WHERE {where} AND destination_port IS NOT NULL
        GROUP BY destination_port, protocol ORDER BY events DESC LIMIT ?
        """,
        [*params, limit],
    )
    total = sum(int(row["events"] or 0) for row in rows)
    return [
        {
            "port": int(row["destination_port"]),
            "service": PORT_SERVICES.get(int(row["destination_port"]), "Custom"),
            "protocol": "UDP" if str(row["protocol"]).upper() == "UDP" else "TCP",
            "events": int(row["events"] or 0),
            "blocked": int(row["blocked"] or 0),
            "allowed": int(row["allowed"] or 0),
            "sharePercent": _share(int(row["events"] or 0), total),
        }
        for row in rows
    ]


async def _top_source_ips(
    db: Database,
    window: TimeWindow,
    server_id: Optional[str],
    limit: int = 10,
    sources: Optional[Tuple[str, ...]] = None,
) -> List[Dict[str, Any]]:
    where, params = _where(window, server_id)
    if sources:
        marks = ", ".join("?" for _ in sources)
        where += f" AND source IN ({marks})"
        params.extend(sources)
    rows = await db.fetchall(
        f"""
        SELECT source_ip, MAX(country_code) AS country_code, MAX(country_name) AS country_name,
               MAX(city) AS city, MAX(asn) AS asn, MAX(isp) AS isp,
               COUNT(*) AS events,
               SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked,
               SUM(CASE WHEN action='suspicious' THEN 1 ELSE 0 END) AS suspicious,
               MAX(ts_ms) AS last_ms
        FROM events WHERE {where}
        GROUP BY source_ip ORDER BY events DESC LIMIT ?
        """,
        [*params, limit],
    )
    result = []
    for row in rows:
        class_row = await db.fetchone(
            f"SELECT classification FROM events WHERE {where} AND source_ip = ? "
            "GROUP BY classification ORDER BY COUNT(*) DESC LIMIT 1",
            [*params, row["source_ip"]],
        )
        result.append(
            {
                "ip": row["source_ip"],
                "countryCode": row["country_code"] or "XX",
                "countryName": row["country_name"] or "Unknown",
                "city": row["city"] or "Unknown",
                "asn": row["asn"] or "",
                "isp": row["isp"] or "",
                "events": int(row["events"] or 0),
                "blocked": int(row["blocked"] or 0),
                "suspicious": int(row["suspicious"] or 0),
                "lastSeen": iso_from_ms(row["last_ms"]),
                "primaryClassification": class_row["classification"] if class_row else "Unknown activity",
            }
        )
    return result


async def _top_vps(
    db: Database, window: TimeWindow, server_id: Optional[str], servers: Sequence[Any]
) -> List[Dict[str, Any]]:
    where, params = _where(window, server_id)
    rows = await db.fetchall(
        f"""
        SELECT server_id, COUNT(*) AS total,
               SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked,
               SUM(CASE WHEN action='allowed' THEN 1 ELSE 0 END) AS allowed
        FROM events WHERE {where} GROUP BY server_id ORDER BY total DESC
        """,
        params,
    )
    lookup = {row["id"]: dict(row) for row in servers}
    return [
        {
            "name": lookup.get(row["server_id"], {}).get("name", row["server_id"])
            if row["server_id"] in lookup else row["server_id"],
            "sublabel": (
                f"{lookup[row['server_id']]['city']}, {lookup[row['server_id']]['country_code']}"
                if row["server_id"] in lookup else ""
            ),
            "total": int(row["total"] or 0),
            "blocked": int(row["blocked"] or 0),
            "allowed": int(row["allowed"] or 0),
        }
        for row in rows
    ]


async def _top_domains(
    db: Database, window: TimeWindow, server_id: Optional[str], limit: int = 10
) -> List[Dict[str, Any]]:
    where, params = _where(window, server_id)
    rows = await db.fetchall(
        f"""
        SELECT domain, COUNT(*) AS total,
               SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked,
               SUM(CASE WHEN action='allowed' THEN 1 ELSE 0 END) AS allowed
        FROM events WHERE {where} AND source='Caddy' AND domain IS NOT NULL
        GROUP BY domain ORDER BY total DESC LIMIT ?
        """,
        [*params, limit],
    )
    return [
        {
            "name": row["domain"],
            "sublabel": "Observed HTTP requests",
            "total": int(row["total"] or 0),
            "blocked": int(row["blocked"] or 0),
            "allowed": int(row["allowed"] or 0),
        }
        for row in rows
    ]


async def _http_status_distribution(
    db: Database, window: TimeWindow, server_id: Optional[str]
) -> List[Dict[str, Any]]:
    where, params = _where(window, server_id)
    row = await db.fetchone(
        f"""
        SELECT
          SUM(CASE WHEN http_status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS s2xx,
          SUM(CASE WHEN http_status BETWEEN 300 AND 399 THEN 1 ELSE 0 END) AS s3xx,
          SUM(CASE WHEN http_status IN (401,403) THEN 1 ELSE 0 END) AS denied,
          SUM(CASE WHEN http_status = 404 THEN 1 ELSE 0 END) AS notfound,
          SUM(CASE WHEN http_status = 429 THEN 1 ELSE 0 END) AS ratelimit,
          SUM(CASE WHEN http_status BETWEEN 500 AND 599 THEN 1 ELSE 0 END) AS s5xx,
          SUM(CASE WHEN http_status IS NOT NULL AND http_status NOT BETWEEN 200 AND 599 THEN 1 ELSE 0 END) AS other
        FROM events WHERE {where} AND source = 'Caddy'
        """,
        params,
    )
    values = dict(row) if row else {}
    return [
        {"name": "2xx OK", "value": int(values.get("s2xx", 0) or 0), "color": "#10b981", "detail": "Observed successful HTTP responses"},
        {"name": "3xx Redirect", "value": int(values.get("s3xx", 0) or 0), "color": "#22d3ee", "detail": "Observed redirects"},
        {"name": "401 / 403 Denied", "value": int(values.get("denied", 0) or 0), "color": "#f59e0b", "detail": "HTTP authentication or authorization response"},
        {"name": "404 Not Found", "value": int(values.get("notfound", 0) or 0), "color": "#818cf8", "detail": "Unmatched path (not automatically an attack)"},
        {"name": "429 Rate Limit", "value": int(values.get("ratelimit", 0) or 0), "color": "#f97316", "detail": "Explicit rate-limit response"},
        {"name": "5xx Upstream", "value": int(values.get("s5xx", 0) or 0), "color": "#f43f5e", "detail": "Observed server/upstream errors"},
    ]


async def _event_categories(
    db: Database, window: TimeWindow, server_id: Optional[str]
) -> List[Dict[str, Any]]:
    where, params = _where(window, server_id)
    rows = await db.fetchall(
        f"SELECT classification, COUNT(*) AS value FROM events WHERE {where} "
        "GROUP BY classification ORDER BY value DESC",
        params,
    )
    return [
        {
            "name": row["classification"],
            "value": int(row["value"] or 0),
            "color": CLASSIFICATION_COLORS.get(row["classification"], "#64748b"),
        }
        for row in rows
    ]


async def _top_isps(
    db: Database, window: TimeWindow, server_id: Optional[str], limit: int = 8
) -> List[Dict[str, Any]]:
    where, params = _where(window, server_id)
    rows = await db.fetchall(
        f"""
        SELECT asn, MAX(isp) AS isp, MAX(country_code) AS country_code,
               COUNT(*) AS events,
               SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked
        FROM events WHERE {where} AND asn != ''
        GROUP BY asn ORDER BY events DESC LIMIT ?
        """,
        [*params, limit],
    )
    return [
        {
            "asn": row["asn"],
            "isp": row["isp"] or row["asn"],
            "countryCode": row["country_code"] or "XX",
            "events": int(row["events"] or 0),
            "blockedPercent": round((int(row["blocked"] or 0) / max(1, int(row["events"] or 0))) * 100),
        }
        for row in rows
    ]


# ---------------------------------------------------------------------------
# Caddy analytics


def _status_bucket(status: Optional[int]) -> str:
    if status is None:
        return "Unknown"
    if 200 <= status <= 299:
        return "2xx OK"
    if 300 <= status <= 399:
        return "3xx Redirect"
    if status in (401, 403):
        return "401 / 403"
    if status == 404:
        return "404 Not Found"
    if status == 429:
        return "429 Rate Limit"
    if 500 <= status <= 599:
        return "5xx Error"
    return "Other"


STATUS_COLORS = {
    "2xx OK": "#10b981", "3xx Redirect": "#22d3ee", "401 / 403": "#f59e0b",
    "404 Not Found": "#818cf8", "429 Rate Limit": "#f97316",
    "5xx Error": "#e11d48", "Other": "#64748b", "Unknown": "#475569",
}


async def _caddy_percentile(
    db: Database, window: TimeWindow, server_id: Optional[str], bucket_start: int,
    bucket_end: int, fraction: float, domain: Optional[str] = "all"
) -> float:
    base = (
        "source = 'Caddy' AND response_time_ms IS NOT NULL "
        "AND ts_ms >= ? AND ts_ms < ?"
    )
    p: List[Any] = [bucket_start, bucket_end]
    if server_id and server_id != "all":
        base += " AND server_id = ?"
        p.append(server_id)
    if domain and domain != "all":
        base += " AND domain = ?"
        p.append(domain)
    count = await db.scalar(f"SELECT COUNT(*) FROM events WHERE {base}", p)
    if not count:
        return 0.0
    offset = min(int(count) - 1, max(0, int((count - 1) * fraction)))
    row = await db.fetchone(
        f"SELECT response_time_ms FROM events WHERE {base} "
        "ORDER BY response_time_ms LIMIT 1 OFFSET ?",
        [*p, offset],
    )
    return round(float(row[0]), 1) if row and row[0] is not None else 0.0


async def caddy_analytics(
    db: Database,
    server_id: Optional[str],
    window: TimeWindow,
    domain: Optional[str] = "all",
    online_seconds: int = 90,
) -> Dict[str, Any]:
    where, params = _where(window, server_id)
    domain_clause = ""
    domain_params: List[Any] = []
    if domain and domain not in {"all", ""}:
        domain_clause = " AND domain = ?"
        domain_params = [domain]
    where_full = where + domain_clause
    params_full = [*params, *domain_params]

    summary = await db.fetchone(
        f"""
        SELECT COUNT(*) AS total,
               SUM(CASE WHEN action='blocked' OR http_status IN (401,403,429) THEN 1 ELSE 0 END) AS denied,
               COUNT(DISTINCT source_ip) AS visitors,
               SUM(CASE WHEN auth_outcome IN ('failure','denied') OR http_status=401 THEN 1 ELSE 0 END) AS auth_failures,
               SUM(CASE WHEN classification LIKE 'mTLS %' AND action='blocked' THEN 1 ELSE 0 END) AS mtls,
               SUM(CASE WHEN classification = 'mTLS authentication success' OR (auth_method = 'mtls-cert' AND auth_outcome = 'success') THEN 1 ELSE 0 END) AS mtls_success,
               SUM(CASE WHEN classification = 'mTLS missing client certificate' THEN 1 ELSE 0 END) AS missing_certificates,
               SUM(CASE WHEN classification='Country restriction' THEN 1 ELSE 0 END) AS country_restrictions,
               AVG(response_time_ms) AS avg_ms
        FROM events WHERE {where_full} AND source='Caddy'
        """,
        params_full,
    )
    s = dict(summary) if summary else {}
    mtls_row = await db.fetchone(
        f"SELECT COUNT(*) AS c FROM events WHERE {where} "
        "AND classification LIKE 'mTLS %' AND action='blocked'",
        params,
    )
    total = int(s.get("total", 0) or 0)
    mtls_count = int(mtls_row["c"] or 0) if mtls_row else 0
    mtls_available = await _mtls_availability(
        db, server_id or "all", int(online_seconds)
    )
    mtls_category_rows = await db.fetchall(
        f"SELECT classification, COUNT(*) AS c FROM events WHERE {where_full} "
        "AND classification LIKE 'mTLS %' GROUP BY classification ORDER BY c DESC",
        params_full,
    )
    denied = int(s.get("denied", 0) or 0)
    duration_sec = max(1, int((window.end_ms - window.start_ms) / 1000))

    status_rows = await db.fetchall(
        f"SELECT http_status, COUNT(*) AS c FROM events WHERE {where_full} "
        "AND source='Caddy' GROUP BY http_status",
        params_full,
    )
    status_map: Dict[str, int] = {}
    for row in status_rows:
        label = _status_bucket(row["http_status"])
        status_map[label] = status_map.get(label, 0) + int(row["c"] or 0)

    method_rows = await db.fetchall(
        f"SELECT http_method, COUNT(*) AS c FROM events WHERE {where_full} "
        "AND source='Caddy' AND http_method IS NOT NULL GROUP BY http_method ORDER BY c DESC",
        params_full,
    )
    method_colors = ["#22d3ee", "#6366f1", "#94a3b8", "#10b981", "#f59e0b", "#ef4444", "#a855f7"]

    domain_rows = await db.fetchall(
        f"""
        SELECT domain, COUNT(*) AS requests,
               SUM(CASE WHEN action='blocked' OR http_status IN (401,403,429) THEN 1 ELSE 0 END) AS denied,
               AVG(response_time_ms) AS avg_ms,
               MAX(CASE WHEN s.mtls_enabled=1 THEN 1 ELSE 0 END) AS mtls
        FROM events e JOIN servers s ON s.id=e.server_id
        WHERE e.ts_ms>=? AND e.ts_ms<? AND e.source='Caddy' AND e.domain IS NOT NULL
        {domain_clause.replace('domain', 'e.domain') if domain_clause else ''}
        {"AND e.server_id = ?" if server_id and server_id != 'all' else ''}
        GROUP BY e.domain ORDER BY requests DESC LIMIT 20
        """,
        [window.start_ms, window.end_ms]
        + domain_params
        + ([server_id] if server_id and server_id != "all" else []),
    )
    path_rows = await db.fetchall(
        f"""
        SELECT http_path, domain, COUNT(*) AS requests,
               SUM(CASE WHEN http_status>=400 THEN 1 ELSE 0 END) AS errors,
               AVG(response_time_ms) AS avg_ms
        FROM events WHERE {where_full} AND source='Caddy' AND http_path IS NOT NULL
        GROUP BY domain, http_path ORDER BY requests DESC LIMIT 20
        """,
        params_full,
    )
    country_rows = await db.fetchall(
        f"""
        SELECT country_code, country_name, COUNT(*) AS requests,
               SUM(CASE WHEN action='blocked' OR http_status IN (401,403,429) THEN 1 ELSE 0 END) AS denied
        FROM events WHERE {where_full} AND source='Caddy' AND country_code != 'XX'
        GROUP BY country_code ORDER BY requests DESC LIMIT 12
        """,
        params_full,
    )

    # Percentiles per bucket: bounded queries, never loads the event table.
    response_series = []
    labels = bucket_labels(window)
    for index in range(window.bucket_count):
        start = window.start_ms + index * window.bucket_ms
        end = min(window.end_ms, start + window.bucket_ms)
        p50, p95, p99 = await asyncio.gather(
            _caddy_percentile(db, window, server_id, start, end, 0.50, domain),
            _caddy_percentile(db, window, server_id, start, end, 0.95, domain),
            _caddy_percentile(db, window, server_id, start, end, 0.99, domain),
        )
        response_series.append({"label": labels[index], "p50": p50, "p95": p95, "p99": p99})

    patterns = [
        ("sp-dotfile", "Dotfile & secret discovery (.env, .git/config)", "Credential Probe",
         "http_path LIKE '%.env%' OR http_path LIKE '%.git%'"),
        ("sp-traversal", "Path traversal sequence (../, %2e%2e/)", "Directory Traversal",
         "http_path LIKE '%../%' OR http_path LIKE '%2e%2e%'"),
        ("sp-wordpress", "WordPress / XML-RPC probing", "CMS Probe",
         "http_path LIKE '%wp-login%' OR http_path LIKE '%xmlrpc%'"),
        ("sp-actuator", "Actuator / debug endpoint probing", "Configuration Probe",
         "http_path LIKE '%actuator%' OR http_path LIKE '%/debug%'"),
        ("sp-cgi", "CGI / shell path probing", "Command Execution Probe",
         "http_path LIKE '%cgi-bin%' OR http_path LIKE '%/bin/sh%'"),
        ("sp-admin", "Common administrative path probing", "Admin Probe",
         "http_path LIKE '/admin%' OR http_path LIKE '%/phpmyadmin%'"),
    ]
    suspicious_patterns = []
    for pattern_id, pattern, category, condition in patterns:
        row = await db.fetchone(
            f"""
            SELECT COUNT(*) AS hits, COUNT(DISTINCT source_ip) AS ips,
                   MAX(http_path) AS sample_path,
                   SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked
            FROM events WHERE {where_full} AND source='Caddy' AND ({condition})
            """,
            params_full,
        )
        hits = int(row["hits"] or 0) if row else 0
        if hits <= 0:
            continue
        sample = await db.fetchone(
            f"SELECT http_path FROM events WHERE {where_full} AND source='Caddy' AND ({condition}) "
            "ORDER BY ts_ms DESC LIMIT 1",
            params_full,
        )
        suspicious_patterns.append(
            {
                "id": pattern_id,
                "pattern": pattern,
                "category": category,
                "hits": hits,
                "uniqueIps": int(row["ips"] or 0),
                "samplePath": (sample["http_path"] if sample else "") or "",
                "actionTaken": "Blocked by edge policy" if int(row["blocked"] or 0) > 0 else "Observed only",
            }
        )

    recent = await _recent_events(db, window, server_id, 30, sources=("Caddy",), domain=domain)
    domains = [row["domain"] for row in await db.fetchall(
        "SELECT DISTINCT domain FROM events WHERE domain IS NOT NULL ORDER BY domain"
    )]

    return {
        "domains": domains,
        "summary": {
            "totalRequests": total,
            "requestsPerSecond": round(total / duration_sec, 2),
            "allowedRequests": max(0, total - denied),
            "deniedRequests": denied,
            "uniqueVisitors": int(s.get("visitors", 0) or 0),
            "authFailures": int(s.get("auth_failures", 0) or 0),
            "mtlsRejections": int(mtls_row["c"] or 0) if mtls_row else 0,
            "missingClientCertificates": int(s.get("missing_certificates", 0) or 0),
            "successfulMtlsAuthentications": int(s.get("mtls_success", 0) or 0),
            "countryRestrictions": int(s.get("country_restrictions", 0) or 0),
            "avgResponseTimeMs": round(float(s.get("avg_ms") or 0.0), 1),
            "p95ResponseTimeMs": await _caddy_percentile(
                db, window, server_id, window.start_ms, window.end_ms, 0.95, domain
            ),
        },
        "statusCodes": [
            {"name": name, "value": value, "color": STATUS_COLORS.get(name, "#64748b")}
            for name, value in sorted(status_map.items(), key=lambda item: item[1], reverse=True)
        ],
        "httpMethods": [
            {
                "name": row["http_method"],
                "value": int(row["c"] or 0),
                "color": method_colors[index % len(method_colors)],
            }
            for index, row in enumerate(method_rows)
        ],
        "topDomains": [
            {
                "domain": row["domain"],
                "requests": int(row["requests"] or 0),
                "denied": int(row["denied"] or 0),
                "avgMs": round(float(row["avg_ms"] or 0.0), 1),
                "mtlsEnforced": bool(row["mtls"]),
            }
            for row in domain_rows
        ],
        "topPaths": [
            {
                "path": row["http_path"],
                "domain": row["domain"] or "",
                "requests": int(row["requests"] or 0),
                "status4xx5xx": int(row["errors"] or 0),
                "avgMs": round(float(row["avg_ms"] or 0.0), 1),
                "flagged": bool(
                    any(
                        token in (row["http_path"] or "")
                        for token in (".env", ".git", "wp-login", "actuator", "cgi-bin", "../")
                    )
                ),
            }
            for row in path_rows
        ],
        "sourceCountries": [
            {
                "countryCode": row["country_code"],
                "countryName": row["country_name"] or row["country_code"],
                "requests": int(row["requests"] or 0),
                "denied": int(row["denied"] or 0),
            }
            for row in country_rows
        ],
        "responseTimeSeries": response_series,
        "suspiciousPatterns": suspicious_patterns,
        "mtlsCategories": [
            {
                "name": row["classification"],
                "value": int(row["c"] or 0),
                "color": CLASSIFICATION_COLORS.get(row["classification"], "#64748b"),
            }
            for row in mtls_category_rows
        ],
        "mtlsMonitoringAvailable": bool(mtls_available["rejection_available"]),
        "mtlsSuccessMonitoringAvailable": bool(mtls_available["success_available"]),
        "mtlsMissingMonitoringAvailable": bool(mtls_available["missing_available"]),
        "mtlsRejectionMonitoringAvailable": bool(mtls_available["rejection_available"]),
        "mtlsSuccessState": mtls_available.get("success_state", "unavailable"),
        "mtlsMissingState": mtls_available.get("missing_state", "unavailable"),
        "mtlsRejectionState": mtls_available.get("rejection_state", "unavailable"),
        "mtlsSuccessDetail": mtls_available.get("success_detail", ""),
        "mtlsMissingDetail": mtls_available.get("missing_detail", ""),
        "mtlsRejectionDetail": mtls_available.get("rejection_detail", ""),
        "mtlsAvailabilityDetail": mtls_available.get("detail", ""),
        "recentRequests": recent,
    }


async def _recent_events(
    db: Database,
    window: TimeWindow,
    server_id: Optional[str],
    limit: int,
    sources: Optional[Tuple[str, ...]] = None,
    domain: Optional[str] = None,
) -> List[Dict[str, Any]]:
    where, params = _where(window, server_id)
    if sources:
        marks = ", ".join("?" for _ in sources)
        where += f" AND source IN ({marks})"
        params.extend(sources)
    if domain and domain != "all":
        where += " AND domain = ?"
        params.append(domain)
    rows = await db.fetchall(
        f"SELECT * FROM events WHERE {where} ORDER BY ts_ms DESC LIMIT ?",
        [*params, max(1, min(limit, 200))],
    )
    servers = {row["id"]: dict(row) for row in await db.fetchall("SELECT * FROM servers")}
    return [event_to_api(row, servers.get(row["server_id"], {})) for row in rows]


async def firewall_analytics(
    db: Database, settings: Any, server_id: Optional[str], window: TimeWindow
) -> Dict[str, Any]:
    where, params = _where(window, server_id)
    base = f"{where} AND source='Linux firewall'"
    summary = await db.fetchone(
        f"""
        SELECT COUNT(*) AS total,
               SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked,
               SUM(CASE WHEN protocol='TCP' THEN 1 ELSE 0 END) AS tcp,
               SUM(CASE WHEN protocol='UDP' THEN 1 ELSE 0 END) AS udp,
               COUNT(DISTINCT source_ip) AS sources
        FROM events WHERE {base}
        """,
        params,
    )
    s = dict(summary) if summary else {}
    total_blocked = int(s.get("blocked", 0) or 0)

    scan_start_ms = max(
        window.start_ms,
        window.end_ms - settings.port_scan_window_minutes * 60_000,
    )
    scanner_rows = await db.fetchall(
        f"""
        SELECT source_ip, COUNT(*) AS attempts,
               COUNT(DISTINCT destination_port) AS distinct_ports,
               MIN(ts_ms) AS first_ms, MAX(ts_ms) AS last_ms,
               MAX(country_code) AS country_code, MAX(country_name) AS country_name,
               MAX(asn) AS asn, MAX(isp) AS isp
        FROM events WHERE {base} AND action='blocked' AND destination_port IS NOT NULL
          AND ts_ms >= ?
        GROUP BY source_ip
        HAVING COUNT(DISTINCT destination_port) >= ?
        ORDER BY distinct_ports DESC, attempts DESC LIMIT 50
        """,
        [*params, scan_start_ms, settings.port_scan_distinct_ports],
    )
    scanner_ips = [row["source_ip"] for row in scanner_rows]

    top_ports = await _top_ports(db, window, server_id, limit=10, sources=("Linux firewall",))
    top_ips = await _top_source_ips(db, window, server_id, limit=10, sources=("Linux firewall",))
    country_rows = await db.fetchall(
        f"""
        SELECT country_code, country_name, COUNT(*) AS blocked
        FROM events WHERE {base} AND country_code != 'XX'
        GROUP BY country_code ORDER BY blocked DESC LIMIT 12
        """,
        params,
    )
    country_total = sum(int(row["blocked"] or 0) for row in country_rows)

    labels = bucket_labels(window)
    bucket_rows = await db.fetchall(
        f"""
        SELECT CAST((ts_ms - ?) / ? AS INTEGER) AS bucket,
               SUM(CASE WHEN protocol='TCP' THEN 1 ELSE 0 END) AS tcp,
               SUM(CASE WHEN protocol='UDP' THEN 1 ELSE 0 END) AS udp
        FROM events WHERE {base} GROUP BY bucket ORDER BY bucket
        """,
        [window.start_ms, window.bucket_ms, *params],
    )
    bucket_map = {int(row["bucket"]): dict(row) for row in bucket_rows}
    scan_bucket_map: Dict[int, int] = {}
    if scanner_ips:
        marks = ", ".join("?" for _ in scanner_ips)
        scan_rows = await db.fetchall(
            f"""
            SELECT CAST((ts_ms - ?) / ? AS INTEGER) AS bucket, COUNT(*) AS c
            FROM events WHERE {base} AND source_ip IN ({marks})
            GROUP BY bucket ORDER BY bucket
            """,
            [window.start_ms, window.bucket_ms, *params, *scanner_ips],
        )
        scan_bucket_map = {int(row["bucket"]): int(row["c"] or 0) for row in scan_rows}
    blocked_over_time = [
        {
            "label": labels[index],
            "tcp": int(bucket_map.get(index, {}).get("tcp", 0) or 0) if index in bucket_map else 0,
            "udp": int(bucket_map.get(index, {}).get("udp", 0) or 0) if index in bucket_map else 0,
            "portScan": scan_bucket_map.get(index, 0),
        }
        for index in range(window.bucket_count)
    ]

    peak_row = await db.fetchone(
        f"""
        SELECT MAX(c) FROM (
          SELECT COUNT(*) AS c FROM events WHERE {base} GROUP BY ts_ms / 60000
        )
        """,
        params,
    )
    port_scanners = []
    for row in scanner_rows[:20]:
        port_rows = await db.fetchall(
            f"SELECT destination_port FROM events WHERE {base} AND source_ip = ? "
            "AND destination_port IS NOT NULL GROUP BY destination_port "
            "ORDER BY COUNT(*) DESC LIMIT 8",
            [*params, row["source_ip"]],
        )
        vps_row = await db.fetchone(
            f"SELECT s.name FROM events e JOIN servers s ON s.id=e.server_id "
            f"WHERE e.ts_ms>=? AND e.ts_ms<? AND e.source='Linux firewall' AND e.source_ip=? "
            "GROUP BY s.name ORDER BY COUNT(*) DESC LIMIT 1"
            + (f" AND e.server_id = ?" if server_id and server_id != "all" else ""),
            [window.start_ms, window.end_ms, row["source_ip"]]
            + ([server_id] if server_id and server_id != "all" else []),
        )
        engine_row = await db.fetchone(
            f"SELECT firewall_engine FROM events WHERE {base} AND source_ip=? "
            "AND firewall_engine IS NOT NULL ORDER BY ts_ms DESC LIMIT 1",
            [*params, row["source_ip"]],
        )
        port_scanners.append(
            {
                "ip": row["source_ip"],
                "countryCode": row["country_code"] or "XX",
                "countryName": row["country_name"] or "Unknown",
                "asn": row["asn"] or "",
                "isp": row["isp"] or "",
                "distinctPorts": int(row["distinct_ports"] or 0),
                "portsSample": [int(p["destination_port"]) for p in port_rows],
                "attempts": int(row["attempts"] or 0),
                "targetVps": vps_row["name"] if vps_row else "",
                "lastSeen": iso_from_ms(row["last_ms"]),
                "engine": (engine_row["firewall_engine"] if engine_row else None) or "netfilter",
            }
        )

    tcp = int(s.get("tcp", 0) or 0)
    udp = int(s.get("udp", 0) or 0)
    return {
        "summary": {
            "totalBlocked": total_blocked,
            "tcpBlocked": tcp,
            "udpBlocked": udp,
            "uniqueSources": int(s.get("sources", 0) or 0),
            "suspectedPortScans": len(scanner_ips),
            "peakEventsPerMin": int(peak_row[0] or 0) if peak_row else 0,
        },
        "protocolBreakdown": [
            {"name": "TCP Blocked", "value": tcp, "color": "#ef4444"},
            {"name": "UDP Blocked", "value": udp, "color": "#f59e0b"},
        ],
        "topPorts": [
            {
                "port": item["port"],
                "service": item["service"],
                "protocol": item["protocol"],
                "events": item["events"],
                "blocked": item["blocked"],
                "allowed": item["allowed"],
                "sharePercent": _share(item["events"], sum(p["events"] for p in top_ports) or 1),
            }
            for item in top_ports
        ],
        "topSourceIps": top_ips,
        "topCountries": [
            {
                "countryCode": row["country_code"],
                "countryName": row["country_name"] or row["country_code"],
                "blocked": int(row["blocked"] or 0),
                "sharePercent": _share(int(row["blocked"] or 0), country_total),
            }
            for row in country_rows
        ],
        "blockedOverTime": blocked_over_time,
        "portScanners": port_scanners,
        "recentEvents": await _recent_events(
            db, window, server_id, 30, sources=("Linux firewall",)
        ),
    }


async def ssh_analytics(
    db: Database, settings: Any, server_id: Optional[str], window: TimeWindow
) -> Dict[str, Any]:
    where, params = _where(window, server_id)
    base = f"{where} AND source='SSH'"
    summary = await db.fetchone(
        f"""
        SELECT
          SUM(CASE WHEN classification='SSH authentication failure' THEN 1 ELSE 0 END) AS failed,
          SUM(CASE WHEN classification='Successful authentication' THEN 1 ELSE 0 END) AS success,
          COUNT(DISTINCT CASE WHEN classification='SSH authentication failure' THEN source_ip END) AS sources
        FROM events WHERE {base}
        """,
        params,
    )
    s = dict(summary) if summary else {}

    username_rows = await db.fetchall(
        f"""
        SELECT username, COUNT(*) AS attempts FROM events
        WHERE {base} AND classification='SSH authentication failure' AND username IS NOT NULL
        GROUP BY username ORDER BY attempts DESC LIMIT 12
        """,
        params,
    )
    username_total = sum(int(row["attempts"] or 0) for row in username_rows)

    method_rows = await db.fetchall(
        f"""
        SELECT auth_method, classification, COUNT(*) AS c FROM events
        WHERE {base} GROUP BY auth_method, classification ORDER BY c DESC
        """,
        params,
    )
    method_map: Dict[str, int] = {}
    for row in method_rows:
        if row["classification"] == "SSH authentication failure":
            label = f"{str(row['auth_method'] or 'unknown').title()} (Rejected)"
        elif row["classification"] == "Successful authentication":
            label = f"{str(row['auth_method'] or 'unknown').title()} (Accepted)"
        else:
            label = "Other"
        method_map[label] = method_map.get(label, 0) + int(row["c"] or 0)
    method_colors = ["#ef4444", "#f59e0b", "#fb923c", "#10b981", "#22d3ee", "#818cf8"]

    timeline_rows = await db.fetchall(
        f"""
        SELECT CAST((ts_ms - ?) / ? AS INTEGER) AS bucket,
               SUM(CASE WHEN classification='SSH authentication failure' THEN 1 ELSE 0 END) AS failed,
               SUM(CASE WHEN classification='Successful authentication' THEN 1 ELSE 0 END) AS success
        FROM events WHERE {base} GROUP BY bucket ORDER BY bucket
        """,
        [window.start_ms, window.bucket_ms, *params],
    )
    timeline_map = {int(row["bucket"]): dict(row) for row in timeline_rows}
    labels = bucket_labels(window)

    country_rows = await db.fetchall(
        f"""
        SELECT country_code, country_name,
               SUM(CASE WHEN classification='SSH authentication failure' THEN 1 ELSE 0 END) AS failed,
               SUM(CASE WHEN classification='Successful authentication' THEN 1 ELSE 0 END) AS success
        FROM events WHERE {base} AND country_code != 'XX'
        GROUP BY country_code ORDER BY failed DESC LIMIT 12
        """,
        params,
    )

    cutoff_ms = window.end_ms - settings.ssh_bruteforce_window_minutes * 60_000
    brute_rows = await db.fetchall(
        f"""
        SELECT source_ip, COUNT(*) AS attempts,
               COUNT(DISTINCT username) AS usernames,
               MIN(ts_ms) AS first_ms, MAX(ts_ms) AS last_ms,
               MAX(country_code) AS country_code, MAX(country_name) AS country_name,
               MAX(isp) AS isp
        FROM events WHERE {where} AND source='SSH'
          AND classification='SSH authentication failure' AND ts_ms >= ?
        GROUP BY source_ip HAVING COUNT(*) >= ?
        ORDER BY attempts DESC LIMIT 25
        """,
        [*params, cutoff_ms, settings.ssh_bruteforce_threshold],
    )
    brute_alerts = []
    for row in brute_rows:
        banned = await db.fetchone(
            f"SELECT 1 FROM events WHERE {where} AND source='Fail2Ban' "
            "AND source_ip=? AND classification='Fail2Ban ban' LIMIT 1",
            [*params, row["source_ip"]],
        )
        users = await db.fetchall(
            f"SELECT DISTINCT username FROM events WHERE {where} AND source='SSH' "
            "AND source_ip=? AND username IS NOT NULL LIMIT 10",
            [*params, row["source_ip"]],
        )
        vps_row = await db.fetchone(
            f"SELECT s.name FROM events e JOIN servers s ON s.id=e.server_id "
            f"WHERE e.ts_ms>=? AND e.ts_ms<? AND e.source='SSH' AND e.source_ip=? "
            "GROUP BY s.name ORDER BY COUNT(*) DESC LIMIT 1"
            + (f" AND e.server_id=?" if server_id and server_id != "all" else ""),
            [window.start_ms, window.end_ms, row["source_ip"]]
            + ([server_id] if server_id and server_id != "all" else []),
        )
        brute_alerts.append(
            {
                "ip": row["source_ip"],
                "countryCode": row["country_code"] or "XX",
                "countryName": row["country_name"] or "Unknown",
                "isp": row["isp"] or "",
                "attempts": int(row["attempts"] or 0),
                "targetedUsernames": [u["username"] for u in users],
                "targetVps": vps_row["name"] if vps_row else "",
                "firstSeen": iso_from_ms(row["first_ms"]),
                "lastSeen": iso_from_ms(row["last_ms"]),
                "status": "Banned (Fail2Ban)" if banned else "Active Probe",
            }
        )

    ban_rows = await db.fetchall(
        f"""
        SELECT source_ip, MAX(ts_ms) AS ts_ms, MAX(rule_id) AS jail,
               MAX(country_code) AS country_code, MAX(country_name) AS country_name,
               MAX(server_id) AS server_id
        FROM events WHERE {where} AND source='Fail2Ban' AND classification='Fail2Ban ban'
        GROUP BY source_ip ORDER BY ts_ms DESC LIMIT 50
        """,
        params,
    )
    servers = {row["id"]: dict(row) for row in await db.fetchall("SELECT * FROM servers")}
    banned_ips = []
    for row in ban_rows:
        failures = await db.scalar(
            f"SELECT COUNT(*) FROM events WHERE {where} AND source='SSH' "
            "AND classification='SSH authentication failure' AND source_ip=?",
            [*params, row["source_ip"]],
        )
        banned_ips.append(
            {
                "ip": row["source_ip"],
                "countryCode": row["country_code"] or "XX",
                "countryName": row["country_name"] or "Unknown",
                "jail": row["jail"] or "unknown",
                "targetVps": servers.get(row["server_id"], {}).get("name", ""),
                "bannedAt": iso_from_ms(row["ts_ms"]),
                "expiresIn": "Unknown",
                "failures": int(failures or 0),
            }
        )

    return {
        "summary": {
            "failedLogins": int(s.get("failed", 0) or 0),
            "successfulLogins": int(s.get("success", 0) or 0),
            "uniqueSourceIps": int(s.get("sources", 0) or 0),
            "suspectedBruteForceIps": len(brute_rows),
            "fail2banBannedIps": len(ban_rows),
        },
        "topUsernames": [
            {
                "username": row["username"],
                "attempts": int(row["attempts"] or 0),
                "sharePercent": _share(int(row["attempts"] or 0), username_total),
            }
            for row in username_rows
        ],
        "authMethods": [
            {
                "name": label,
                "value": value,
                "color": method_colors[index % len(method_colors)],
            }
            for index, (label, value) in enumerate(method_map.items())
        ],
        "timeline": [
            {
                "label": labels[index],
                "failed": int(timeline_map.get(index, {}).get("failed", 0) or 0)
                if index in timeline_map else 0,
                "successful": int(timeline_map.get(index, {}).get("success", 0) or 0)
                if index in timeline_map else 0,
            }
            for index in range(window.bucket_count)
        ],
        "sourceCountries": [
            {
                "countryCode": row["country_code"],
                "countryName": row["country_name"] or row["country_code"],
                "failed": int(row["failed"] or 0),
                "successful": int(row["success"] or 0),
            }
            for row in country_rows
        ],
        "bruteForceAlerts": brute_alerts,
        "bannedIps": banned_ips,
        "recentEvents": await _recent_events(db, window, server_id, 30, sources=("SSH",)),
    }


async def ip_intelligence(
    db: Database,
    geoip: GeoIPService,
    settings: Any,
    address: str,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=24)
    window = TimeWindow(
        start_ms=int(start.timestamp() * 1000),
        end_ms=int(now.timestamp() * 1000),
        previous_start_ms=int((start - timedelta(hours=24)).timestamp() * 1000),
        previous_end_ms=int(start.timestamp() * 1000),
        bucket_ms=2 * 3600 * 1000,
        bucket_count=12,
        start=start,
        end=now,
        preset="24h",
    )
    rows = await db.fetchall(
        "SELECT * FROM events WHERE source_ip = ? AND ts_ms >= ? ORDER BY ts_ms DESC LIMIT 5000",
        (address, int((now - timedelta(days=settings.retention_days)).timestamp() * 1000)),
    )
    summary = await db.fetchone(
        """
        SELECT COUNT(*) AS total, MIN(ts_ms) AS first_ms, MAX(ts_ms) AS last_ms,
               SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked,
               SUM(CASE WHEN action='suspicious' THEN 1 ELSE 0 END) AS suspicious,
               SUM(CASE WHEN action='allowed' THEN 1 ELSE 0 END) AS allowed
        FROM events WHERE source_ip = ?
        """,
        (address,),
    )
    s = dict(summary) if summary else {}
    servers = {row["id"]: dict(row) for row in await db.fetchall("SELECT * FROM servers")}
    event_api = [event_to_api(row, servers.get(row["server_id"], {})) for row in rows]
    targets = sorted({item["vpsName"] for item in event_api if item["vpsName"]})
    ports = sorted({item["destinationPort"] for item in event_api if item["destinationPort"]})
    class_rows = await db.fetchall(
        "SELECT classification, COUNT(*) AS c FROM events WHERE source_ip = ? "
        "GROUP BY classification ORDER BY c DESC",
        (address,),
    )
    geo_cols, geo_api = geoip.as_location(address)

    bucket_rows = await db.fetchall(
        """
        SELECT CAST((ts_ms - ?) / ? AS INTEGER) AS bucket,
               SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked,
               SUM(CASE WHEN action='suspicious' THEN 1 ELSE 0 END) AS suspicious,
               SUM(CASE WHEN action='allowed' THEN 1 ELSE 0 END) AS allowed
        FROM events WHERE source_ip = ? AND ts_ms >= ? AND ts_ms < ?
        GROUP BY bucket
        """,
        (window.start_ms, window.bucket_ms, address, window.start_ms, window.end_ms),
    )
    bucket_map = {int(row["bucket"]): dict(row) for row in bucket_rows}
    labels = [f"-{(window.bucket_count - index) * 2}h" for index in range(window.bucket_count)]

    reputation_note = (
        "External IP reputation is disabled. Enable it explicitly on the backend "
        "with a server-side provider key if required."
        if not settings.ip_reputation_enabled
        else "IP reputation provider is enabled but no live score provider is configured."
    )

    return {
        "ip": address,
        "geo": geo_api,
        "isp": geo_cols["isp"],
        "asn": geo_cols["asn"],
        "organization": geo_cols["organization"],
        "firstSeen": iso_from_ms(s.get("first_ms")),
        "lastSeen": iso_from_ms(s.get("last_ms")),
        "totalEvents": int(s.get("total", 0) or 0),
        "blockedEvents": int(s.get("blocked", 0) or 0),
        "suspiciousEvents": int(s.get("suspicious", 0) or 0),
        "allowedEvents": int(s.get("allowed", 0) or 0),
        "targetedServers": targets,
        "targetedPorts": ports,
        "classifications": [
            {"name": row["classification"], "count": int(row["c"] or 0)} for row in class_rows
        ],
        "activityHistory": [
            {
                "label": labels[index],
                "blocked": int(bucket_map.get(index, {}).get("blocked", 0) or 0)
                if index in bucket_map else 0,
                "suspicious": int(bucket_map.get(index, {}).get("suspicious", 0) or 0)
                if index in bucket_map else 0,
                "allowed": int(bucket_map.get(index, {}).get("allowed", 0) or 0)
                if index in bucket_map else 0,
            }
            for index in range(window.bucket_count)
        ],
        "associatedEvents": event_api[:25],
        "geoAvailable": bool(geo_cols["country_code"] != "XX"),
        "reputation": {
            "providerConfigured": bool(settings.ip_reputation_enabled),
            "providerName": "Disabled" if not settings.ip_reputation_enabled else "Backend proxy",
            "score": None,
            "note": reputation_note,
        },
    }


async def list_events(
    db: Database,
    server_id: Optional[str],
    window: TimeWindow,
    limit: int = 200,
) -> List[Dict[str, Any]]:
    return await _recent_events(db, window, server_id, limit)


async def live_events(
    db: Database, server_id: Optional[str], limit: int = 40
) -> List[Dict[str, Any]]:
    where = "1=1"
    params: List[Any] = []
    if server_id and server_id != "all":
        where = "server_id = ?"
        params.append(server_id)
    rows = await db.fetchall(
        f"SELECT * FROM events WHERE {where} ORDER BY ts_ms DESC LIMIT ?",
        [*params, max(1, min(limit, 200))],
    )
    servers = {row["id"]: dict(row) for row in await db.fetchall("SELECT * FROM servers")}
    return [event_to_api(row, servers.get(row["server_id"], {})) for row in rows]


async def list_servers(db: Database, settings: Any) -> List[Dict[str, Any]]:
    rows = await db.fetchall("SELECT * FROM servers ORDER BY name")
    since = now_ms() - 24 * 3600 * 1000
    count_rows = await db.fetchall(
        """
        SELECT server_id, COUNT(*) AS incoming,
               SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked
        FROM events WHERE ts_ms >= ? GROUP BY server_id
        """,
        (since,),
    )
    counts = {
        row["server_id"]: (int(row["incoming"] or 0), int(row["blocked"] or 0))
        for row in count_rows
    }
    return [
        server_to_api(row, settings, *counts.get(row["id"], (0, 0))) for row in rows
    ]


async def get_server(db: Database, settings: Any, server_id: str) -> Optional[Dict[str, Any]]:
    row = await db.fetchone("SELECT * FROM servers WHERE id=?", (server_id,))
    if row is None:
        return None
    since = now_ms() - 24 * 3600 * 1000
    counts = await db.fetchone(
        "SELECT COUNT(*) AS incoming, SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked "
        "FROM events WHERE server_id=? AND ts_ms>=?",
        (server_id, since),
    )
    return server_to_api(
        row, settings,
        int(counts["incoming"] or 0) if counts else 0,
        int(counts["blocked"] or 0) if counts else 0,
    )
