"""Central redaction and input sanitization helpers.

The agent redacts before transmission and the backend redacts again.  Raw
logs are never persisted: only a bounded, redacted summary is stored.
"""

from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_MAX_SUMMARY = 600
_SENSITIVE_KEYS = {
    "authorization", "auth", "cookie", "set-cookie", "password", "passwd",
    "pwd", "secret", "token", "access_token", "refresh_token", "id_token", "xlab_session",
    "api_key", "apikey", "api-key", "key", "session", "sessionid",
    "session_id", "csrf", "csrf_token", "xsrf", "client_secret", "private_key",
    "signature", "sig", "code", "otp", "subject", "serial", "serial_number",
    "client_certificate_subject", "client_certificate_serial", "certificate_subject",
    "certificate_serial", "jwt", "cookie_value", "set_cookie",
}

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)[A-Z0-9 ]*-----.*?"
    r"-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)[A-Z0-9 ]*-----",
    re.DOTALL | re.IGNORECASE,
)

_HEADER_PATTERNS = [
    re.compile(r"(?i)\b(authorization|proxy-authorization)\s*[:=]\s*[^\r\n]+"),
    re.compile(r"(?i)\b(cookie|set-cookie)\s*[:=]\s*[^\r\n]+"),
    re.compile(r"(?i)\b(x-api-key|api-key|apikey|x-auth-token)\s*[:=]\s*[^\s,;]+"),
]

_KV_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|access_token|refresh_token|"
    r"api_key|apikey|session|sessionid|csrf|csrf_token|xsrf|client_secret|signature|sig|"
    r"subject|serial|serial_number|client_certificate_subject|client_certificate_serial|"
    r"certificate_subject|certificate_serial|jwt)"
    r"\s*([=:])\s*([^\s&,;\"'}]+)"
)

_BEARER_PATTERN = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def sanitize_text(value: Optional[Any], max_length: int = _MAX_SUMMARY) -> str:
    if value is None:
        return ""
    text = str(value)
    text = _CONTROL_RE.sub(" ", text)
    text = " ".join(text.split())
    return text[:max_length]


def redact_text(value: Optional[Any], max_length: int = _MAX_SUMMARY) -> str:
    if value is None:
        return ""
    text = _PEM_RE.sub("[REDACTED PEM]", str(value))
    text = _JWT_RE.sub("[REDACTED JWT]", text)
    text = re.sub(r"([?&][^=\s&]+)=([^&\s]+)", r"\1=[REDACTED]", text)
    for pattern in _HEADER_PATTERNS:
        text = pattern.sub(lambda m: f"{m.group(1)}: [REDACTED]", text)
    text = _KV_PATTERN.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    text = _BEARER_PATTERN.sub(lambda m: f"{m.group(1)} [REDACTED]", text)
    text = _CONTROL_RE.sub(" ", text)
    text = " ".join(text.split())
    return text[:max_length]


def redact_url(url: str, max_length: int = _MAX_SUMMARY) -> str:
    try:
        parts = urlsplit(url)
        query = []
        for key, value in parse_qsl(parts.query, keep_blank_values=True):
            query.append((key, "[REDACTED]" if key.lower() in _SENSITIVE_KEYS else value))
        sanitized = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))
        return redact_text(sanitized, max_length)
    except ValueError:
        return redact_text(url, max_length)
