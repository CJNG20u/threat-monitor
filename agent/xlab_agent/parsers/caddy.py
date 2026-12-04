"""Caddy JSON access and runtime log parsing."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Sequence

from ..redact import redact, redact_url, sanitize
from .common import (
    ATTACK_PATH_PATTERNS,
    header_value,
    host_without_port,
    iso,
    make_event_id,
    parse_datetime,
    resolve_forwarded_ip,
)

TLS_HANDSHAKE_RE = re.compile(
    r"(?:TLS handshake error|tls handshake error).*?(?:from\s+(?P<ip>\[?[0-9a-fA-F:.]+\]?)(?::(?P<port>\d+))?)?",
    re.IGNORECASE,
)
REMOTE_RE = re.compile(r"from\s+(?P<ip>\[?[0-9a-fA-F:.]+\]?)(?::(?P<port>\d+))?", re.IGNORECASE)
CERT_ERROR_HINTS = (
    "client didn't provide a certificate",
    "client certificate",
    "certificate required",
    "bad certificate",
    "unknown certificate",
    "failed to verify client certificate",
    "mtls",
)


def _tls_version(value: Any) -> str:
    mapping = {769: "TLS1.0", 770: "TLS1.1", 771: "TLS1.2", 772: "TLS1.3"}
    try:
        return mapping.get(int(value), str(value))
    except (TypeError, ValueError):
        return str(value or "")


def _suspicious_path(path: str) -> bool:
    lowered = (path or "").lower()
    return any(pattern in lowered for pattern in ATTACK_PATH_PATTERNS)


def _classify(
    status: Optional[int],
    method: str,
    path: str,
    tls: Dict[str, Any],
) -> tuple[str, str, Optional[str], Optional[str], str]:
    """Return (classification, action, auth_method, auth_outcome, evidence)."""
    suspicious = _suspicious_path(path)
    client_cert = bool(
        tls.get("client_certificate_fingerprint")
        or tls.get("client_certificate_subject")
    )
    auth_method = "mtls-cert" if client_cert else None
    auth_outcome: Optional[str] = None

    if status in (495, 496):
        return (
            "mTLS rejection",
            "blocked",
            "mtls-cert",
            "failure",
            f"HTTP {status} client certificate rejection observed",
        )
    if status == 429:
        return (
            "Rate limit exceeded",
            "suspicious",
            auth_method,
            auth_outcome,
            f"HTTP 429 rate-limit response for {method} {path}",
        )
    if status == 401:
        return (
            "HTTP authentication failure",
            "suspicious",
            auth_method,
            "failure",
            f"HTTP 401 authentication failure/challenge for {method} {path}",
        )
    if suspicious:
        action = "blocked" if status in {401, 403, 405, 429, 495, 496} else "suspicious"
        return (
            "Suspicious HTTP request",
            action,
            auth_method,
            auth_outcome,
            f"HTTP {status} matched conservative probe pattern: {method} {path}",
        )
    if status in {502, 503, 504}:
        return (
            "Reverse proxy failure",
            "info",
            auth_method,
            auth_outcome,
            f"HTTP {status} upstream/reverse-proxy failure observed: {method} {path}",
        )
    if status == 403:
        return (
            "HTTP request denied",
            "blocked",
            auth_method,
            auth_outcome,
            f"HTTP 403 denial observed; policy cause not asserted: {method} {path}",
        )
    if status is not None and 200 <= status < 400:
        if client_cert:
            auth_outcome = "success"
            return (
                "Successful authentication",
                "allowed",
                "mtls-cert",
                "success",
                f"HTTP {status} with verified client certificate: {method} {path}",
            )
        return (
            "Allowed connection",
            "allowed",
            auth_method,
            auth_outcome,
            f"HTTP {status} response observed: {method} {path}",
        )
    if status is not None and status >= 500:
        return (
            "Unknown activity",
            "info",
            auth_method,
            auth_outcome,
            f"HTTP {status} upstream/server response: {method} {path}",
        )
    return (
        "Unknown activity",
        "info",
        auth_method,
        auth_outcome,
        f"HTTP {status} observation without a specific security conclusion: {method} {path}",
    )


def parse_access_line(
    line: str,
    origin_key: str,
    trusted_proxies: Sequence[Any] = (),
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    request = data.get("request") or {}
    if not isinstance(request, dict):
        return None
    remote_ip = str(request.get("remote_ip") or "").strip()
    if not remote_ip:
        return None
    forwarded = header_value(request.get("headers") or {}, "X-Forwarded-For")
    source_ip = resolve_forwarded_ip(remote_ip, forwarded, trusted_proxies)
    timestamp = parse_datetime(data.get("ts"))
    if timestamp is None:
        timestamp = now or datetime.now(timezone.utc)
    tls = request.get("tls") if isinstance(request.get("tls"), dict) else {}
    host = str(request.get("host") or "").strip()
    domain = host_without_port(host)
    method = sanitize(request.get("method"), 16).upper()
    path = redact_url(str(request.get("uri") or ""), 2048)
    status_value = data.get("status")
    try:
        status = int(status_value) if status_value is not None else None
    except (TypeError, ValueError):
        status = None
    destination_port = 443 if tls else 80
    if host.count(":") == 1:
        try:
            destination_port = int(host.rsplit(":", 1)[1])
        except ValueError:
            pass
    classification, action, auth_method, auth_outcome, evidence = _classify(
        status, method, path, tls
    )
    source = "mTLS" if classification == "mTLS rejection" else "Caddy"
    if source == "mTLS":
        auth_method = "mtls-cert"
    duration = data.get("duration")
    try:
        duration_ms = round(float(duration) * 1000.0, 1) if duration is not None else None
    except (TypeError, ValueError):
        duration_ms = None
    size = data.get("size")
    try:
        response_size = int(size) if size is not None else None
    except (TypeError, ValueError):
        response_size = None
    content_key = (
        f"caddy:{host}:{method}:{path}:{status}:{response_size}:{duration_ms}:"
        f"{request.get('remote_port')}:{header_value(request.get('headers') or {}, 'User-Agent')}"
    )
    event = {
        "event_id": make_event_id(source, timestamp, source_ip, destination_port, content_key),
        "timestamp": iso(timestamp),
        "source": source,
        "classification": classification,
        "action": action,
        "source_ip": source_ip,
        "source_port": _int_or_none(request.get("remote_port")),
        "destination_port": destination_port,
        "protocol": "HTTPS" if tls else "HTTP",
        "domain": domain or None,
        "http_method": method or None,
        "http_path": path or None,
        "http_status": status,
        "response_time_ms": duration_ms,
        "response_size": response_size,
        "user_agent": redact(header_value(request.get("headers") or {}, "User-Agent"), 512) or None,
        "auth_method": auth_method,
        "auth_outcome": auth_outcome,
        "tls_version": _tls_version(tls.get("version")) or None,
        "tls_cipher": str(tls.get("cipher_suite") or "")[:128] or None,
        "log_evidence": evidence,
        "raw_log_summary": redact(line, 600),
        "dedupe_key": origin_key,
    }
    return {key: value for key, value in event.items() if value is not None}


def parse_runtime_line(
    line: str,
    origin_key: str,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    message = str(data.get("msg") or data.get("message") or "")
    error = str(data.get("error") or "")
    combined = f"{message} {error}"
    lowered = combined.lower()
    policy_geo = (
        ("country" in lowered or "geo" in lowered)
        and any(word in lowered for word in ("deny", "denied", "block", "blocked", "restrict"))
    )
    reverse_proxy_failure = (
        "reverse_proxy" in lowered and any(word in lowered for word in ("error", "failed", "unavailable"))
    )
    if not policy_geo and not reverse_proxy_failure and (
        "tls" not in lowered and "certificate" not in lowered and "handshake" not in lowered
    ):
        return None
    timestamp = parse_datetime(data.get("ts")) or now or datetime.now(timezone.utc)
    source_ip = ""
    source_port = None
    request = data.get("request") if isinstance(data.get("request"), dict) else {}
    if request:
        source_ip = str(request.get("remote_ip") or "").strip()
        source_port = _int_or_none(request.get("remote_port"))
    if not source_ip:
        match = REMOTE_RE.search(combined)
        if match:
            source_ip = match.group("ip").strip("[]")
            source_port = _int_or_none(match.group("port"))
    if not source_ip:
        return None
    if policy_geo:
        classification = "Country restriction"
        action = "blocked"
        source = "Caddy"
        auth_method = None
        auth_outcome = None
        evidence = "Caddy runtime log explicitly reports a geographic policy denial"
    elif reverse_proxy_failure:
        classification = "Reverse proxy failure"
        action = "info"
        source = "Caddy"
        auth_method = None
        auth_outcome = None
        evidence = "Caddy runtime log reports a reverse-proxy/upstream failure"
    elif any(hint in lowered for hint in CERT_ERROR_HINTS):
        classification = "mTLS rejection"
        action = "blocked"
        source = "mTLS"
        auth_method = "mtls-cert"
        auth_outcome = "failure"
        evidence = "Caddy runtime log reports a client-certificate/mTLS failure"
    else:
        classification = "TLS handshake failure"
        action = "info"
        source = "mTLS"
        auth_method = None
        auth_outcome = None
        evidence = "Caddy runtime log reports a TLS handshake failure (not asserted as mTLS)"
    content_key = f"caddy-runtime:{source}:{message}:{error}:{timestamp.isoformat()}"
    return {
        "event_id": make_event_id(source, timestamp, source_ip, 443, content_key),
        "timestamp": iso(timestamp),
        "source": source,
        "classification": classification,
        "action": action,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_port": 443,
        "protocol": "TLS",
        "auth_method": auth_method,
        "auth_outcome": auth_outcome,
        "log_evidence": evidence,
        "raw_log_summary": redact(line, 600),
        "dedupe_key": origin_key,
    }


def _int_or_none(value: Any) -> Optional[int]:
    try:
        return int(value) if value is not None and str(value) != "" else None
    except (TypeError, ValueError):
        return None
