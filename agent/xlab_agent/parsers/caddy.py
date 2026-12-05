"""Caddy JSON access and runtime log parsing.

Runtime messages are never persisted or transmitted. Only an allowlisted
classification, source address, timestamp and bounded evidence are emitted.
Certificate subjects, serial numbers, private keys, query parameters, cookies,
JWTs and authorization headers never leave the agent.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Sequence
from urllib.parse import unquote, urlsplit

from ..redact import redact, sanitize
from .common import (
    ATTACK_PATH_PATTERNS,
    header_value,
    host_without_port,
    iso,
    make_event_id,
    parse_datetime,
    resolve_forwarded_ip,
    valid_ip,
)

REMOTE_RE = re.compile(
    r"\bfrom\s+(?P<ip>\[[0-9a-fA-F:]+\]|\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)"
    r"(?::(?P<port>\d+))?",
    re.IGNORECASE,
)
JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
LONG_OPAQUE_RE = re.compile(r"\b[A-Za-z0-9_-]{24,}\b")

TLS_HINTS = ("tls handshake", "tls:", "handshake error", "tls handshake error")
MISSING_HINTS = (
    "didn't provide a certificate",
    "did not provide a certificate",
    "no client certificate",
    "certificate required",
    "client certificate required",
    "missing client certificate",
)
REVOKED_HINTS = ("revoked", "revocation")
EXPIRED_HINTS = ("expired", "not yet valid")
HOSTNAME_HINTS = (
    "hostname",
    "not valid for",
    "valid for",
    "name constraint",
    "does not match",
    "doesn't match",
    "san ",
    "subject alternative",
)
INVALID_HINTS = (
    "unknown authority",
    "unknown certificate",
    "bad certificate",
    "invalid certificate",
    "failed to verify",
    "verify certificate",
    "certificate signed by",
)
SUCCESS_HINTS = (
    "client certificate verified",
    "client certificate authenticated",
    "certificate authentication succeeded",
    "mtls success",
)
CLIENT_AUTH_HINTS = (
    "client certificate",
    "client cert",
    "client authentication",
    "peer certificate",
    "mtls",
    "client didn't provide",
    "client did not provide",
    "client certificate required",
)
MAINTENANCE_HINTS = (
    "crl updated",
    "crl refresh",
    "crl fetched",
    "crl loaded",
    "certificate renewal",
    "certificate renewed",
    "certificate updated",
    "signature verified",
    "upstream certificate",
    "server certificate",
)
GEO_HINTS = ("country", "geo", "geographic")
POLICY_HINTS = ("deny", "denied", "block", "blocked", "restrict", "reject")


def _tls_version(value: Any) -> str:
    mapping = {769: "TLS1.0", 770: "TLS1.1", 771: "TLS1.2", 772: "TLS1.3"}
    try:
        return mapping.get(int(value), str(value))
    except (TypeError, ValueError):
        return str(value or "")


def _suspicious_path(path: str) -> bool:
    lowered = (path or "").lower()
    return any(pattern in lowered for pattern in ATTACK_PATH_PATTERNS)


def sanitize_path(uri: str) -> str:
    """Keep only a path, never query parameters or embedded tokens."""
    try:
        path = urlsplit(uri or "").path or "/"
    except ValueError:
        path = "/"
    decoded = unquote(path)
    if JWT_RE.search(decoded) or LONG_OPAQUE_RE.search(decoded):
        return "/[REDACTED]"
    path = JWT_RE.sub("[REDACTED]", path)
    path = LONG_OPAQUE_RE.sub("[REDACTED]", path)
    return path[:2048]


def _certificate_kind(lowered: str) -> Optional[str]:
    """Classify only explicit client-side certificate authentication evidence.

    Generic certificate messages, CRL maintenance, successful signature
    verification and upstream/server-certificate errors are deliberately
    ignored. If evidence is insufficient, the caller falls back to a generic
    TLS handshake event rather than claiming an mTLS failure.
    """
    if not any(hint in lowered for hint in CLIENT_AUTH_HINTS):
        return None
    if any(hint in lowered for hint in MAINTENANCE_HINTS):
        return None
    if any(hint in lowered for hint in REVOKED_HINTS):
        return "mTLS certificate revoked"
    if any(hint in lowered for hint in EXPIRED_HINTS):
        return "mTLS certificate expired"
    if any(hint in lowered for hint in MISSING_HINTS):
        return "mTLS certificate missing"
    if any(hint in lowered for hint in HOSTNAME_HINTS):
        return "mTLS hostname mismatch"
    if any(hint in lowered for hint in INVALID_HINTS):
        return "mTLS certificate invalid"
    if any(hint in lowered for hint in SUCCESS_HINTS):
        return "mTLS authentication success"
    return None


def _classify_access(
    status: Optional[int],
    method: str,
    path: str,
    tls: Dict[str, Any],
    mtls_marker: bool,
    mtls_missing_marker: bool = False,
) -> tuple[str, str, Optional[str], Optional[str], str]:
    """Return (classification, action, auth_method, auth_outcome, evidence)."""
    suspicious = _suspicious_path(path)
    # A boolean marker emitted by Caddy after client-certificate
    # authentication is the explicit success signal. Bare HTTP success,
    # fingerprints, subjects, or serials are never used for authentication.
    auth_method = "mtls-cert" if mtls_marker else None
    auth_outcome: Optional[str] = None

    # Missing client certificate requires both the explicit Caddy marker and
    # the abort status. Status 0 alone, a 403, or a generic TLS error is not
    # enough to infer a missing certificate.
    if mtls_missing_marker and status == 0:
        return (
            "mTLS missing client certificate",
            "blocked",
            "mtls-cert",
            "failure",
            f"HTTP aborted without a response and Caddy reported an explicit missing client-certificate marker: {method} {path}",
        )

    if status in {495, 496}:
        return (
            "HTTP request denied",
            "blocked",
            None,
            None,
            f"Nonstandard HTTP {status} observed; certificate cause is not asserted without documented evidence",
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
        if mtls_marker:
            return (
                "mTLS authentication success",
                "allowed",
                "mtls-cert",
                "success",
                f"HTTP {status} request carried the Caddy client-authentication marker: {method} {path}",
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
    if not valid_ip(source_ip):
        return None
    timestamp = parse_datetime(data.get("ts"))
    if timestamp is None:
        timestamp = now or datetime.now(timezone.utc)
    tls = request.get("tls") if isinstance(request.get("tls"), dict) else {}
    host = sanitize(request.get("host"), 253)
    domain = sanitize(host_without_port(host), 253)
    method = sanitize(request.get("method"), 16).upper()
    path = sanitize_path(str(request.get("uri") or ""))
    status_value = data.get("status")
    try:
        status = int(status_value) if status_value is not None else None
    except (TypeError, ValueError):
        status = None
    marker_value = data.get("xlab_mtls_authenticated")
    mtls_marker = marker_value is True or (
        isinstance(marker_value, str) and marker_value.strip().lower() == "true"
    )
    missing_value = data.get("xlab_mtls_missing")
    mtls_missing_marker = missing_value is True or (
        isinstance(missing_value, str) and missing_value.strip().lower() == "true"
    )
    secure = bool(tls) or mtls_marker or mtls_missing_marker
    destination_port = 443 if secure else 80
    if host.count(":") == 1:
        try:
            destination_port = int(host.rsplit(":", 1)[1])
        except ValueError:
            pass
    classification, action, auth_method, auth_outcome, evidence = _classify_access(
        status, method, path, tls, mtls_marker, mtls_missing_marker
    )
    # Access-log HTTP events always remain Caddy HTTP requests, including
    # successful mTLS-authenticated requests, so totals/domains/status/latency
    # are not lost or double-counted.
    source = "Caddy"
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
    # Never persist the raw JSON line: it can include query parameters,
    # certificate subjects/serials, cookies, authorization headers or JWTs.
    safe_summary = (
        f"Caddy access {method} {path} status={status} host={domain or 'unknown'} "
        f"protocol={'HTTPS' if secure else 'HTTP'} duration_ms={duration_ms} size={response_size}"
    )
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
        "protocol": "HTTPS" if secure else "HTTP",
        "domain": domain or None,
        "http_method": method or None,
        "http_path": path or None,
        "http_status": status,
        "response_time_ms": duration_ms,
        "response_size": response_size,
        "user_agent": redact(header_value(request.get("headers") or {}, "User-Agent"), 512) or None,
        "auth_method": auth_method,
        "auth_outcome": auth_outcome,
        "policy_reason": (
            "http_access_mtls_marker" if classification == "mTLS authentication success"
            else "missing_client_certificate" if classification == "mTLS missing client certificate"
            else "http_status_unverified" if status in {495, 496}
            else "http_auth" if status == 401
            else "http_policy" if status == 403
            else "rate_limit" if status == 429
            else "http_probe" if classification == "Suspicious HTTP request"
            else "upstream" if status in {502, 503, 504}
            else "http_allowed" if status is not None and 200 <= status < 400
            else "unknown"
        ),
        "tls_version": sanitize(_tls_version(tls.get("version")), 32) or None,
        "tls_cipher": sanitize(tls.get("cipher_suite"), 128) or None,
        "log_evidence": evidence,
        "raw_log_summary": redact(safe_summary, 600),
        "dedupe_key": origin_key,
    }
    return {key: value for key, value in event.items() if value is not None}


def parse_runtime_line(
    line: str,
    origin_key: str,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    """Parse allowlisted structured Caddy runtime messages.

    The raw message is used only in memory for classification. It is never
    copied into the event, queue payload or database.
    """
    try:
        data = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    message = str(data.get("msg") or data.get("message") or "")
    error = str(data.get("error") or "")
    lowered = f"{message} {error}".lower()

    geo_policy = any(hint in lowered for hint in GEO_HINTS) and any(
        hint in lowered for hint in POLICY_HINTS
    )
    reverse_proxy_failure = any(
        hint in lowered
        for hint in ("reverse_proxy", "dial tcp", "connection refused", "upstream connect")
    ) and any(hint in lowered for hint in ("error", "failed", "unavailable", "refused"))
    certificate_class = _certificate_kind(lowered)
    is_tls = any(hint in lowered for hint in TLS_HINTS)
    if not geo_policy and not reverse_proxy_failure and not certificate_class and not is_tls:
        return None

    timestamp = parse_datetime(data.get("ts")) or now or datetime.now(timezone.utc)
    source_ip = ""
    source_port = None
    request = data.get("request") if isinstance(data.get("request"), dict) else {}
    if request:
        source_ip = str(request.get("remote_ip") or "").strip()
        source_port = _int_or_none(request.get("remote_port"))
    if not source_ip:
        match = REMOTE_RE.search(f"{message} {error}")
        if match:
            source_ip = match.group("ip").strip("[]")
            source_port = _int_or_none(match.group("port"))
    if not source_ip or not valid_ip(source_ip):
        # A runtime record without a valid peer address cannot be attributed.
        return None

    if geo_policy:
        classification = "Country restriction"
        action = "blocked"
        source = "mTLS"
        auth_method = None
        auth_outcome = "failure"
        evidence = "Caddy runtime explicitly reports a geographic policy denial"
    elif reverse_proxy_failure:
        classification = "Reverse proxy failure"
        action = "info"
        source = "Caddy"
        auth_method = None
        auth_outcome = None
        evidence = "Caddy runtime reports a reverse-proxy/upstream failure"
    elif certificate_class:
        classification = certificate_class
        action = "allowed" if classification == "mTLS authentication success" else "blocked"
        source = "mTLS"
        auth_method = "mtls-cert"
        auth_outcome = "success" if action == "allowed" else "failure"
        evidence = f"Caddy runtime explicit client-certificate evidence: {classification}"
    elif is_tls:
        classification = "TLS handshake failure"
        action = "info"
        source = "mTLS"
        auth_method = None
        auth_outcome = None
        evidence = "Caddy runtime reports a TLS handshake failure (not asserted as mTLS)"
    else:
        return None

    safe_summary = (
        f"Caddy runtime {classification} from {source_ip}; raw journal message withheld"
    )
    content_key = f"caddy-runtime:{classification}:{source_ip}:{source_port}:{timestamp.isoformat()}"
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
        "policy_reason": (
            "geographic_policy" if classification == "Country restriction"
            else "tls_handshake" if classification in {
                "TLS handshake failure", "mTLS rejection", "mTLS certificate missing",
                "mTLS certificate invalid", "mTLS certificate expired", "mTLS certificate revoked",
                "mTLS hostname mismatch", "mTLS authentication success",
            }
            else "upstream" if classification == "Reverse proxy failure"
            else "unknown"
        ),
        "log_evidence": evidence,
        "raw_log_summary": redact(safe_summary, 600),
        "dedupe_key": f"runtime:{classification}:{source_ip}:{source_port}",
    }


def _int_or_none(value: Any) -> Optional[int]:
    try:
        return int(value) if value is not None and str(value) != "" else None
    except (TypeError, ValueError):
        return None
