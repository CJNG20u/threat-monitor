"""Pydantic schemas for dashboard and agent APIs."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

EventSource = Literal["Caddy", "Linux firewall", "SSH", "Fail2Ban", "mTLS"]
EventAction = Literal["blocked", "suspicious", "allowed", "info"]
EventClassification = Literal[
    "Firewall blocked connection",
    "SSH authentication failure",
    "mTLS rejection",
    "mTLS authentication success",
    "mTLS certificate missing",
    "mTLS missing client certificate",
    "mTLS certificate invalid",
    "mTLS certificate expired",
    "mTLS certificate revoked",
    "mTLS hostname mismatch",
    "Country restriction",
    "Suspicious HTTP request",
    "Possible port scan",
    "Rate limit exceeded",
    "Allowed connection",
    "Successful authentication",
    "Fail2Ban ban",
    "Fail2Ban unban",
    "TLS handshake failure",
    "HTTP authentication failure",
    "HTTP request denied",
    "Reverse proxy failure",
    "Unknown activity",
]
ProtocolType = Literal["TCP", "UDP", "HTTPS", "HTTP", "SSH", "TLS", "ICMP", "ICMPv6"]
AuthMethod = Literal["publickey", "password", "keyboard-interactive", "mtls-cert"]
FirewallEngine = Literal["ufw", "nftables", "iptables", "netfilter"]

CLASSIFICATION_ACTION: Dict[str, str] = {
    "Firewall blocked connection": "blocked",
    "SSH authentication failure": "suspicious",
    "mTLS rejection": "blocked",
    "mTLS authentication success": "allowed",
    "mTLS certificate missing": "blocked",
    "mTLS missing client certificate": "blocked",
    "mTLS certificate invalid": "blocked",
    "mTLS certificate expired": "blocked",
    "mTLS certificate revoked": "blocked",
    "mTLS hostname mismatch": "blocked",
    "Country restriction": "blocked",
    "Suspicious HTTP request": "suspicious",
    "Possible port scan": "suspicious",
    "Rate limit exceeded": "suspicious",
    "Allowed connection": "allowed",
    "Successful authentication": "allowed",
    "Fail2Ban ban": "blocked",
    "Fail2Ban unban": "info",
    "TLS handshake failure": "info",
    "HTTP authentication failure": "suspicious",
    "HTTP request denied": "blocked",
    "Reverse proxy failure": "info",
    "Unknown activity": "info",
}

SOURCES = {"Caddy", "Linux firewall", "SSH", "Fail2Ban", "mTLS"}
CLASSIFICATIONS = set(CLASSIFICATION_ACTION)
PROTOCOLS = {"TCP", "UDP", "HTTPS", "HTTP", "SSH", "TLS", "ICMP", "ICMPv6"}

_IP_RE = re.compile(r"^[0-9a-fA-F:.]+$")


def parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        # Accept epoch seconds or milliseconds.
        seconds = float(value)
        if seconds > 10_000_000_000:
            seconds /= 1000.0
        dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    else:
        text = str(value).strip()
        if not text:
            raise ValueError("timestamp is required")
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError("timestamp must be ISO-8601 or epoch seconds") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_ip(value: Optional[str], *, allow_empty: bool = False) -> str:
    text = (value or "").strip()
    if not text:
        if allow_empty:
            return ""
        raise ValueError("IP address is required")
    try:
        ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValueError("invalid IP address") from exc
    return text


def _clean(value: Optional[str], limit: int) -> Optional[str]:
    if value is None:
        return None
    text = str(value).replace("\x00", "").strip()
    return text[:limit] or None


class AgentEventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: Optional[str] = Field(default=None, max_length=128)
    timestamp: Any
    source: EventSource
    classification: EventClassification = "Unknown activity"
    action: Optional[EventAction] = None
    source_ip: str
    source_port: Optional[int] = Field(default=None, ge=0, le=65535)
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    protocol: ProtocolType = "TCP"
    domain: Optional[str] = Field(default=None, max_length=253)
    http_method: Optional[str] = Field(default=None, max_length=16)
    http_path: Optional[str] = Field(default=None, max_length=2048)
    # 0 is valid for a Caddy-aborted request with no HTTP response.
    http_status: Optional[int] = Field(default=None, ge=0, le=599)
    response_time_ms: Optional[float] = Field(default=None, ge=0, le=3_600_000)
    response_size: Optional[int] = Field(default=None, ge=0, le=2_000_000_000)
    username: Optional[str] = Field(default=None, max_length=256)
    auth_method: Optional[AuthMethod] = None
    auth_outcome: Optional[str] = Field(default=None, max_length=64)
    firewall_engine: Optional[FirewallEngine] = None
    network_interface: Optional[str] = Field(default=None, max_length=64)
    rule_id: Optional[str] = Field(default=None, max_length=256)
    user_agent: Optional[str] = Field(default=None, max_length=512)
    tls_version: Optional[str] = Field(default=None, max_length=32)
    tls_cipher: Optional[str] = Field(default=None, max_length=128)
    policy_reason: Optional[str] = Field(default=None, max_length=256)
    log_evidence: Optional[str] = Field(default=None, max_length=512)
    raw_log_summary: Optional[str] = Field(default=None, max_length=2048)
    jail: Optional[str] = Field(default=None, max_length=128)
    ban_action: Optional[str] = Field(default=None, max_length=32)
    ban_expires_at: Optional[Any] = None
    dedupe_key: Optional[str] = Field(default=None, max_length=512)

    @field_validator("timestamp")
    @classmethod
    def _timestamp(cls, value: Any) -> datetime:
        return parse_timestamp(value)

    @field_validator("source_ip")
    @classmethod
    def _source_ip(cls, value: str) -> str:
        return validate_ip(value)

    @field_validator("destination_ip")
    @classmethod
    def _destination_ip(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not str(value).strip():
            return None
        return validate_ip(value)

    @field_validator("http_method")
    @classmethod
    def _method(cls, value: Optional[str]) -> Optional[str]:
        return _clean(value, 16)

    @field_validator("http_path")
    @classmethod
    def _path(cls, value: Optional[str]) -> Optional[str]:
        return _clean(value, 2048)

    @field_validator("user_agent")
    @classmethod
    def _ua(cls, value: Optional[str]) -> Optional[str]:
        return _clean(value, 512)

    @model_validator(mode="after")
    def _consistency(self) -> "AgentEventIn":
        if self.classification not in CLASSIFICATIONS:
            self.classification = "Unknown activity"
        expected = CLASSIFICATION_ACTION.get(self.classification, "info")
        if self.classification == "Suspicious HTTP request":
            expected = (
                "blocked"
                if self.http_status in {401, 403, 405, 429, 495, 496}
                else "suspicious"
            )
        # Action is derived server-side from classification plus observed
        # evidence; an agent cannot downgrade a blocked denial to allowed.
        self.action = expected  # type: ignore[assignment]
        if self.ban_action and self.ban_action not in {"ban", "unban"}:
            self.ban_action = None
        return self


class AgentEventBatchRaw(BaseModel):
    """Raw batch envelope.

    Individual events are validated one at a time so one malformed event cannot
    discard valid telemetry from the same batch.
    """

    model_config = ConfigDict(extra="forbid")

    events: List[Any] = Field(min_length=1, max_length=5000)
    agent_version: Optional[str] = Field(default=None, max_length=64)
    sent_at: Optional[Any] = None

    @field_validator("sent_at")
    @classmethod
    def _sent_at(cls, value: Any) -> Optional[datetime]:
        return parse_timestamp(value) if value is not None else None


class AgentEventBatch(AgentEventBatchRaw):
    """Backward-compatible strict batch schema used by tests/older callers."""

    events: List[AgentEventIn] = Field(min_length=1)


class CollectorHealth(BaseModel):
    model_config = ConfigDict(extra="ignore")

    configured: bool = False
    active: bool = False
    detail: str = Field(default="", max_length=256)
    last_event_at: Optional[Any] = None
    mtls_success_monitoring: bool = False
    mtls_missing_monitoring: bool = False
    mtls_rejection_monitoring: bool = False

    @field_validator("last_event_at")
    @classmethod
    def _last_event(cls, value: Any) -> Optional[datetime]:
        return parse_timestamp(value) if value is not None else None


class HeartbeatServices(BaseModel):
    model_config = ConfigDict(extra="ignore")

    caddy: Literal["active", "degraded", "inactive"] = "inactive"
    firewall: Literal["active", "inactive"] = "inactive"
    firewallBackend: FirewallEngine = "nftables"
    sshMonitor: Literal["active", "inactive"] = "inactive"
    mtlsEnabled: bool = False


class HeartbeatIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    agent_version: Optional[str] = Field(default=None, max_length=64)
    hostname: Optional[str] = Field(default=None, max_length=253)
    os: Optional[str] = Field(default=None, max_length=128)
    kernel: Optional[str] = Field(default=None, max_length=128)
    uptime_seconds: int = Field(default=0, ge=0)
    cpu_usage: float = Field(default=0, ge=0, le=100)
    ram_usage: float = Field(default=0, ge=0, le=100)
    disk_usage: float = Field(default=0, ge=0, le=100)
    services: HeartbeatServices = Field(default_factory=HeartbeatServices)
    collected_at: Optional[Any] = None
    queue_depth: int = Field(default=0, ge=0)
    dropped_events: int = Field(default=0, ge=0)
    rejected_events: int = Field(default=0, ge=0)
    delivery_failures: int = Field(default=0, ge=0)
    last_delivery_at: Optional[Any] = None
    collectors: Dict[str, CollectorHealth] = Field(default_factory=dict)

    @field_validator("last_delivery_at")
    @classmethod
    def _last_delivery(cls, value: Any) -> Optional[datetime]:
        return parse_timestamp(value) if value is not None else None

    @field_validator("collected_at")
    @classmethod
    def _collected(cls, value: Any) -> Optional[datetime]:
        return parse_timestamp(value) if value is not None else None


class EnrollIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enrollment_token: str = Field(min_length=20, max_length=256)
    hostname: Optional[str] = Field(default=None, max_length=253)
    agent_version: Optional[str] = Field(default=None, max_length=64)
    os: Optional[str] = Field(default=None, max_length=128)
    kernel: Optional[str] = Field(default=None, max_length=128)


class EnrollOut(BaseModel):
    server_id: str
    server_name: str
    agent_token: str
    heartbeat_interval_seconds: int
    event_batch_size: int
    max_event_bytes: int
    server_time: str


class ServerCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=253)
    ipAddress: str = Field(default="", max_length=45)
    countryCode: str = Field(min_length=2, max_length=2)
    countryName: str = Field(min_length=1, max_length=128)
    city: str = Field(min_length=1, max_length=128)
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    firewallBackend: FirewallEngine = "nftables"
    enableCaddy: bool = True
    enableSshMonitor: bool = True
    mtlsEnabled: bool = False

    @field_validator("ipAddress")
    @classmethod
    def _ip(cls, value: str) -> str:
        if not value.strip():
            return ""
        return validate_ip(value)

    @field_validator("countryCode")
    @classmethod
    def _cc(cls, value: str) -> str:
        code = value.strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code):
            raise ValueError("countryCode must be a two-letter ISO code")
        return code

    @field_validator("name", "hostname", "countryName", "city")
    @classmethod
    def _strip(cls, value: str) -> str:
        text = value.strip()
        if not value:
            raise ValueError("value is required")
        return text


class NotificationSettings(BaseModel):
    model_config = ConfigDict(extra="ignore")
    bruteForceAlerts: bool = True
    mtlsRejections: bool = True
    serverOffline: bool = True
    portScanBursts: bool = False


class SettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    apiBaseUrl: str = Field(default="", max_length=512)
    wsBaseUrl: str = Field(default="", max_length=512)
    demoMode: bool = False
    refreshIntervalSec: Literal[5, 15, 30, 60] = 15
    mapAnimationSpeed: Literal[0.5, 1, 1.5, 2] = 1
    dataRetentionDays: Literal[7, 30, 90, 180] = 30
    timezone: str = Field(default="UTC", max_length=64)
    notifications: NotificationSettings = Field(default_factory=NotificationSettings)
    geoIpProvider: Literal[
        "MaxMind GeoLite2 (Local)", "DB-IP Lite (Local)", "IP2Location (Local)"
    ] = "MaxMind GeoLite2 (Local)"
    ipReputationProvider: Literal[
        "None (Disabled)", "AbuseIPDB (Backend Proxy)", "VirusTotal (Backend Proxy)"
    ] = "None (Disabled)"
    theme: Literal["dark", "light", "system"] = "dark"
    privacyMode: bool = False

    @field_validator("apiBaseUrl", "wsBaseUrl")
    @classmethod
    def _url(cls, value: str) -> str:
        text = value.strip()
        if text and not re.match(r"^(https?://|wss?://|/)", text):
            raise ValueError("URL must be relative or http(s)/ws(s)")
        return text


class RetentionConfig(BaseModel):
    days: int
    storage_limit_mb: int


def safe_settings_payload(settings: SettingsUpdate) -> Dict[str, Any]:
    payload = settings.model_dump()
    # FastAPI is the production source of truth: demo mode is frontend-local.
    payload["demoMode"] = False
    payload["ipReputationProvider"] = "None (Disabled)"
    return payload


def timestamp_limits(retention_days: int) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    return now - timedelta(days=retention_days + 1), now + timedelta(minutes=10)
