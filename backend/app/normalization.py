"""Event normalization, server-authoritative action mapping and deduplication."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit

from .geoip import GeoIPService
from .models import AgentEventIn, CLASSIFICATION_ACTION, timestamp_limits
from .redact import redact_text, sanitize_text


def _event_id(
    server_id: str,
    event: AgentEventIn,
    timestamp: datetime,
) -> str:
    material = "|".join(
        [
            server_id,
            event.source,
            timestamp.isoformat(),
            event.source_ip,
            str(event.source_port or ""),
            str(event.destination_port or ""),
            event.classification,
            event.dedupe_key or "",
            event.raw_log_summary or "",
            event.http_method or "",
            event.http_path or "",
            str(event.http_status or ""),
        ]
    )
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()


def _clean_domain(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    text = sanitize_text(value, 253).strip().lower()
    text = text.split(":")[0]
    return text or None


_PATH_TOKEN_RE = re.compile(r"\b(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|[A-Za-z0-9_-]{24,})\b")


def _clean_path(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    try:
        path = urlsplit(value).path or "/"
    except ValueError:
        path = "/"
    decoded = unquote(path)
    if _PATH_TOKEN_RE.search(decoded):
        return "/[REDACTED]"
    path = _PATH_TOKEN_RE.sub("[REDACTED]", path)
    return path[:2048]


def normalize_event(
    event: AgentEventIn,
    server: Dict[str, Any],
    geoip: GeoIPService,
    retention_days: int,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    oldest, newest = timestamp_limits(retention_days)
    timestamp: datetime = event.timestamp
    if timestamp > newest:
        raise ValueError("timestamp is too far in the future")
    if timestamp < oldest:
        raise ValueError("timestamp is outside the retention window")

    server_id = str(server["id"])
    classification = event.classification
    action = event.action or CLASSIFICATION_ACTION.get(classification, "info")
    geo_columns, geo_api = geoip.as_location(event.source_ip)

    # Rows are built with explicit columns only; no arbitrary agent data is
    # interpolated into SQL or persisted verbatim.
    raw = redact_text(event.raw_log_summary, 600)
    if not raw:
        raw = redact_text(
            f"{event.source} {classification} from {event.source_ip}", 600
        )
    evidence = redact_text(event.log_evidence, 512)

    policy_reason = event.policy_reason
    auth_method = event.auth_method
    auth_outcome = event.auth_outcome
    rule_id = event.rule_id
    if classification == "mTLS missing client certificate":
        # This classification is only emitted for the explicit Caddy access
        # marker plus status=0. Keep the canonical denial/authentication fields
        # consistent even if an older agent omitted them.
        action = "blocked"
        auth_method = "mtls-cert"
        auth_outcome = "failure"
        policy_reason = "missing_client_certificate"
    if event.source == "Fail2Ban":
        if event.ban_action:
            auth_outcome = event.ban_action
            policy_reason = f"fail2ban:{event.ban_action}"
        if event.jail:
            rule_id = event.jail

    # Scope agent-supplied IDs to the server so two VPS nodes that observe an
    # identical log line cannot collide in the shared event table.
    source_event_id = event.event_id or _event_id(server_id, event, timestamp)
    scoped_event_id = hashlib.sha256(
        f"{server_id}|{source_event_id}".encode("utf-8", "replace")
    ).hexdigest()
    row = {
        "id": scoped_event_id,
        "server_id": server_id,
        "ts_ms": int(timestamp.timestamp() * 1000),
        "source": event.source,
        "classification": classification,
        "action": action,
        "source_ip": event.source_ip,
        "source_port": event.source_port,
        "destination_ip": event.destination_ip,
        "destination_port": event.destination_port,
        "protocol": event.protocol,
        "domain": _clean_domain(event.domain),
        "http_method": sanitize_text(event.http_method, 16).upper() or None,
        "http_path": _clean_path(event.http_path),
        "http_status": event.http_status,
        "response_time_ms": event.response_time_ms,
        "response_size": event.response_size,
        "username": sanitize_text(event.username, 256) or None,
        "auth_method": auth_method,
        "firewall_engine": event.firewall_engine,
        "network_interface": sanitize_text(event.network_interface, 64) or None,
        "rule_id": sanitize_text(rule_id, 256) or None,
        "user_agent": redact_text(event.user_agent, 512) or None,
        "tls_version": sanitize_text(event.tls_version, 32) or None,
        "tls_cipher": sanitize_text(event.tls_cipher, 128) or None,
        "auth_outcome": sanitize_text(auth_outcome, 64) or None,
        "policy_reason": sanitize_text(policy_reason, 256) or None,
        "log_evidence": evidence or None,
        "raw_log_summary": raw,
        "country_code": geo_columns["country_code"],
        "iso_numeric": geo_columns["iso_numeric"],
        "country_name": geo_columns["country_name"],
        "city": geo_columns["city"],
        "latitude": geo_columns["latitude"],
        "longitude": geo_columns["longitude"],
        "asn": geo_columns["asn"],
        "isp": geo_columns["isp"],
        "organization": geo_columns["organization"],
        "created_at_ms": int(datetime.now(timezone.utc).timestamp() * 1000),
    }
    return row, geo_api


def normalize_batch(
    events: Sequence[AgentEventIn],
    server: Dict[str, Any],
    geoip: GeoIPService,
    retention_days: int,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    rows: List[Dict[str, Any]] = []
    errors: List[str] = []
    seen = set()
    for index, event in enumerate(events):
        try:
            row, _ = normalize_event(event, server, geoip, retention_days)
        except (ValueError, TypeError) as exc:
            errors.append(f"event[{index}]: {exc}")
            continue
        if row["id"] in seen:
            continue
        seen.add(row["id"])
        rows.append(row)
    return rows, errors
