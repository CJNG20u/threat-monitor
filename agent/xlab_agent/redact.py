from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MAX_SUMMARY = 600
SENSITIVE = {
    "authorization", "auth", "cookie", "password", "passwd", "pwd", "secret",
    "token", "access_token", "refresh_token", "api_key", "apikey", "key", "xlab_session",
    "session", "sessionid", "csrf_token", "client_secret", "signature", "sig", "otp", "code",
    "subject", "serial", "serial_number", "client_certificate_subject",
    "client_certificate_serial", "certificate_subject", "certificate_serial",
    "jwt",
}
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)[A-Z0-9 ]*-----.*?"
    r"-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)[A-Z0-9 ]*-----",
    re.DOTALL | re.IGNORECASE,
)
HEADER_PATTERNS = [
    re.compile(r"(?i)\b(authorization|proxy-authorization)\s*[:=]\s*[^\r\n]+"),
    re.compile(r"(?i)\b(cookie|set-cookie)\s*[:=]\s*[^\r\n]+"),
    re.compile(r"(?i)\b(x-api-key|api-key|apikey|x-auth-token)\s*[:=]\s*[^\s,;]+"),
]
KV_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|access_token|refresh_token|"
    r"api_key|apikey|session|sessionid|csrf_token|client_secret|signature|sig|"
    r"subject|serial|serial_number|client_certificate_subject|client_certificate_serial|"
    r"certificate_subject|certificate_serial|jwt)"
    r"\s*([=:])\s*([^\s&,;\"'}]+)"
)
BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def sanitize(value: Optional[Any], limit: int = MAX_SUMMARY) -> str:
    if value is None:
        return ""
    text = CONTROL_RE.sub(" ", str(value))
    return " ".join(text.split())[:limit]


def redact(value: Optional[Any], limit: int = MAX_SUMMARY) -> str:
    if value is None:
        return ""
    text = PEM_RE.sub("[REDACTED PEM]", str(value))
    text = JWT_RE.sub("[REDACTED JWT]", text)
    text = re.sub(r"([?&][^=\s&]+)=([^&\s]+)", r"\1=[REDACTED]", text)
    for pattern in HEADER_PATTERNS:
        text = pattern.sub(lambda m: f"{m.group(1)}: [REDACTED]", text)
    text = KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    text = BEARER_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", text)
    text = CONTROL_RE.sub(" ", text)
    return " ".join(text.split())[:limit]


def redact_url(value: Optional[str], limit: int = 2048) -> str:
    if not value:
        return ""
    try:
        parts = urlsplit(value)
        query = [
            (key, "[REDACTED]" if key.lower() in SENSITIVE else val)
            for key, val in parse_qsl(parts.query, keep_blank_values=True)
        ]
        return redact(
            urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), "")),
            limit,
        )
    except ValueError:
        return redact(value, limit)
