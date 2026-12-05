"""Configuration management for the xLab Threat Monitor backend.

All runtime configuration is provided through environment variables so the
service works identically in Docker Compose and bare-metal deployments.
Production startup fails closed when security-critical configuration is absent,
predictable, too short, or malformed.
"""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

APP_VERSION = "1.0.0"

KNOWN_WEAK_SECRETS = {
    "",
    "change-me",
    "changeme",
    "secret",
    "password",
    "test",
    "xlab-change-this-proxy-secret",
    "replace-with-a-long-random-secret",
    "replace-with-a-long-random-secret-generation-required",
    "replace-me",
    "development-secret",
}
MIN_SECRET_LENGTH = 32


def _env(name: str, default: str) -> str:
    value = os.environ.get(name)
    return default if value is None or value == "" else value


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _optional_bool(name: str) -> Optional[bool]:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return None
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError as exc:  # pragma: no cover - startup configuration error
        raise ValueError(f"{name} must be an integer") from exc


def _float(name: str, default: float) -> float:
    try:
        return float(_env(name, str(default)))
    except ValueError as exc:  # pragma: no cover
        raise ValueError(f"{name} must be a number") from exc


def _list(name: str, default: str = "") -> List[str]:
    raw = _env(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _secret(name: str, default: str = "") -> str:
    direct = os.environ.get(name)
    if direct:
        return direct.strip()
    file_path = os.environ.get(f"{name}_FILE")
    if file_path:
        try:
            return Path(file_path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ValueError(f"{name}_FILE could not be read") from exc
    return default


def _validate_secret(name: str, value: str, required: bool = True) -> None:
    if not value:
        if required:
            raise ValueError(f"{name} is required")
        return
    if value.strip().lower() in KNOWN_WEAK_SECRETS:
        raise ValueError(f"{name} uses a known placeholder or weak value")
    if len(value) < MIN_SECRET_LENGTH:
        raise ValueError(f"{name} must be at least {MIN_SECRET_LENGTH} characters")
    if len(set(value)) < 8:
        raise ValueError(f"{name} does not have enough character diversity")


def _host_networks(values: List[str], name: str) -> List[str]:
    """Validate explicit trusted proxy addresses; only host routes are allowed."""
    result: List[str] = []
    if not values:
        raise ValueError(f"{name} must contain at least one explicit proxy address")
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError(f"{name} contains an invalid address: {value}") from exc
        minimum_prefix = 32 if network.version == 4 else 128
        if network.prefixlen != minimum_prefix:
            raise ValueError(
                f"{name} must list exact proxy hosts (/32 or /128), not broad networks: {value}"
            )
        result.append(str(network))
    return result


def _cidr_networks(values: List[str], name: str) -> List[str]:
    result: List[str] = []
    if not values:
        raise ValueError(f"{name} must contain at least one address or network")
    for value in values:
        try:
            result.append(str(ipaddress.ip_network(value, strict=False)))
        except ValueError as exc:
            raise ValueError(f"{name} contains an invalid address: {value}") from exc
    return result


@dataclass(frozen=True)
class Settings:
    app_name: str = "xLab Threat Monitor"
    version: str = APP_VERSION
    environment: str = "production"
    public_url: str = ""
    agent_public_url: str = ""
    host: str = "0.0.0.0"
    port: int = 8000
    agent_host: str = "0.0.0.0"
    agent_port: int = 8001
    log_level: str = "INFO"
    static_dir: Path = Path("/app/static")

    data_dir: Path = Path("/data")
    db_path: Path = Path("/data/db/threat-monitor.db")
    geoip_dir: Path = Path("/data/geoip")

    # Dashboard authentication. Caddy injects an identity and the proxy secret
    # only after mTLS verification. The app validates the actual network peer
    # independently of any forwarded client address header.
    dashboard_auth_mode: str = "local"  # local | trusted_proxy | token | disabled
    dashboard_api_token: str = ""
    dashboard_identity_header: str = "X-Xlab-User"
    dashboard_proxy_secret: str = ""
    dashboard_setup_token: str = ""
    session_ttl_hours: int = 24
    session_idle_minutes: int = 60
    session_cookie_secure: Optional[bool] = None
    login_requests_per_minute: int = 10
    setup_requests_per_minute: int = 5
    trusted_proxy_addresses: List[str] = field(
        default_factory=lambda: ["127.0.0.1/32", "::1/128"]
    )
    allowed_origins: List[str] = field(default_factory=list)
    ws_allowed_origins: List[str] = field(default_factory=list)

    # Agent ingestion is a separate authorization boundary and, by default,
    # only reachable from explicitly configured private addresses.
    agent_api_enabled: bool = True
    agent_allowed_addresses: List[str] = field(
        default_factory=lambda: ["127.0.0.1/32", "::1/128"]
    )

    max_request_bytes: int = 4 * 1024 * 1024
    max_event_bytes: int = 256 * 1024
    max_batch_events: int = 500
    event_requests_per_minute: int = 120
    enrollment_requests_per_minute: int = 10
    heartbeat_requests_per_minute: int = 60
    dashboard_requests_per_minute: int = 600
    rate_limit_max_keys: int = 10000

    retention_days: int = 30
    retention_interval_seconds: int = 3600
    database_max_mb: int = 4096
    retention_batch_size: int = 5000
    vacuum_enabled: bool = True
    vacuum_min_interval_seconds: int = 86400

    heartbeat_online_seconds: int = 90
    heartbeat_degraded_seconds: int = 300

    port_scan_distinct_ports: int = 15
    port_scan_window_minutes: int = 10
    ssh_bruteforce_threshold: int = 8
    ssh_bruteforce_window_minutes: int = 15

    geoip_enabled: bool = True
    geoip_reload_seconds: int = 300
    ip_reputation_enabled: bool = False

    ws_queue_size: int = 200
    ws_batch_interval_seconds: float = 1.0
    ws_batch_max_events: int = 100
    ws_max_clients: int = 100

    enrollment_ttl_hours: int = 24
    agent_heartbeat_interval_seconds: int = 30

    demo_mode: bool = False

    def __post_init__(self) -> None:
        if self.dashboard_auth_mode not in {"local", "trusted_proxy", "token", "disabled"}:
            raise ValueError(
                "DASHBOARD_AUTH_MODE must be local, trusted_proxy, token or disabled"
            )
        if self.dashboard_auth_mode == "trusted_proxy":
            _validate_secret("DASHBOARD_PROXY_SECRET", self.dashboard_proxy_secret)
            _host_networks(self.trusted_proxy_addresses, "TRUSTED_PROXY_ADDRESSES")
        if self.dashboard_auth_mode == "token":
            _validate_secret("DASHBOARD_API_TOKEN", self.dashboard_api_token)
        if self.dashboard_auth_mode == "disabled" and self.environment.lower() != "test":
            raise ValueError(
                "DASHBOARD_AUTH_MODE=disabled is refused. Use local, trusted_proxy or token."
            )
        if self.dashboard_setup_token and len(self.dashboard_setup_token) < 16:
            raise ValueError("DASHBOARD_SETUP_TOKEN must be at least 16 characters")
        if self.session_ttl_hours < 1 or self.session_ttl_hours > 720:
            raise ValueError("SESSION_TTL_HOURS must be between 1 and 720")
        if self.session_idle_minutes < 5 or self.session_idle_minutes > 10080:
            raise ValueError("SESSION_IDLE_MINUTES must be between 5 and 10080")
        if self.login_requests_per_minute < 1 or self.login_requests_per_minute > 1000:
            raise ValueError("LOGIN_REQUESTS_PER_MINUTE must be between 1 and 1000")
        if self.setup_requests_per_minute < 1 or self.setup_requests_per_minute > 1000:
            raise ValueError("SETUP_REQUESTS_PER_MINUTE must be between 1 and 1000")
        if self.agent_port < 1 or self.agent_port > 65535:
            raise ValueError("AGENT_PORT must be between 1 and 65535")
        if self.port < 1 or self.port > 65535:
            raise ValueError("BACKEND_PORT must be between 1 and 65535")
        if (
            self.agent_port == self.port
            and self.environment.lower() != "test"
        ):
            raise ValueError("AGENT_PORT must differ from BACKEND_PORT for listener isolation")
        from urllib.parse import urlsplit

        for name, url in (("PUBLIC_URL", self.public_url), ("AGENT_PUBLIC_URL", self.agent_public_url)):
            if not url:
                continue
            parsed = urlsplit(url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError(f"{name} must be an absolute http(s) URL")
            if parsed.username or parsed.password:
                raise ValueError(f"{name} must not contain credentials")
        if not re.fullmatch(r"[A-Za-z0-9-]{3,64}", self.dashboard_identity_header or ""):
            raise ValueError("DASHBOARD_IDENTITY_HEADER must be a safe HTTP header name")
        reserved = {
            "authorization",
            "cookie",
            "host",
            "content-length",
            "content-type",
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-real-ip",
        }
        if self.dashboard_identity_header.lower() in reserved:
            raise ValueError("DASHBOARD_IDENTITY_HEADER uses a reserved forwarding header")
        _cidr_networks(self.agent_allowed_addresses, "AGENT_ALLOWED_ADDRESSES")
        if self.retention_days < 1:
            raise ValueError("RETENTION_DAYS must be >= 1")
        if self.max_batch_events < 1 or self.max_batch_events > 5000:
            raise ValueError("MAX_BATCH_EVENTS must be between 1 and 5000")
        if self.max_event_bytes < 1024 or self.max_event_bytes > self.max_request_bytes:
            raise ValueError("MAX_EVENT_BYTES must be between 1024 and MAX_REQUEST_BYTES")
        if self.ws_max_clients < 1 or self.ws_max_clients > 10000:
            raise ValueError("WS_MAX_CLIENTS must be between 1 and 10000")
        if self.rate_limit_max_keys < 100:
            raise ValueError("RATE_LIMIT_MAX_KEYS must be >= 100")
        if self.database_max_mb < 64:
            raise ValueError("DATABASE_MAX_MB must be >= 64")
        if self.agent_api_enabled:
            _cidr_networks(self.agent_allowed_addresses, "AGENT_ALLOWED_ADDRESSES")

    @property
    def secure_cookie(self) -> bool:
        if self.session_cookie_secure is not None:
            return self.session_cookie_secure
        return self.environment.lower() == "production"

    @property
    def static_path(self) -> Path:
        return Path(self.static_dir)

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir = Path(_env("DATA_DIR", "/data"))
        db_path = Path(_env("DATABASE_PATH", str(data_dir / "db" / "threat-monitor.db")))
        geoip_dir = Path(_env("GEOIP_DIR", str(data_dir / "geoip")))
        return cls(
            environment=_env("ENVIRONMENT", "production"),
            public_url=_env("PUBLIC_URL", "").rstrip("/"),
            agent_public_url=_env("AGENT_PUBLIC_URL", "").rstrip("/"),
            host=_env("BACKEND_HOST", "0.0.0.0"),
            port=_int("BACKEND_PORT", 8000),
            agent_host=_env("AGENT_HOST", "0.0.0.0"),
            agent_port=_int("AGENT_PORT", 8001),
            log_level=_env("LOG_LEVEL", "INFO").upper(),
            static_dir=Path(_env("STATIC_DIR", "/app/static")),
            data_dir=data_dir,
            db_path=db_path,
            geoip_dir=geoip_dir,
            dashboard_auth_mode=_env("DASHBOARD_AUTH_MODE", "local").lower(),
            dashboard_api_token=_secret("DASHBOARD_API_TOKEN", ""),
            dashboard_identity_header=_env("DASHBOARD_IDENTITY_HEADER", "X-Xlab-User"),
            dashboard_proxy_secret=_secret("DASHBOARD_PROXY_SECRET", ""),
            dashboard_setup_token=_secret("DASHBOARD_SETUP_TOKEN", ""),
            session_ttl_hours=_int("SESSION_TTL_HOURS", 24),
            session_idle_minutes=_int("SESSION_IDLE_MINUTES", 60),
            session_cookie_secure=_optional_bool("SESSION_COOKIE_SECURE"),
            login_requests_per_minute=_int("LOGIN_REQUESTS_PER_MINUTE", 10),
            setup_requests_per_minute=_int("SETUP_REQUESTS_PER_MINUTE", 5),
            trusted_proxy_addresses=_list(
                "TRUSTED_PROXY_ADDRESSES", "127.0.0.1/32,::1/128"
            ),
            allowed_origins=_list("ALLOWED_ORIGINS", ""),
            ws_allowed_origins=_list("WS_ALLOWED_ORIGINS", ""),
            agent_api_enabled=_bool("AGENT_API_ENABLED", True),
            agent_allowed_addresses=_list(
                "AGENT_ALLOWED_ADDRESSES", "127.0.0.1/32,::1/128"
            ),
            max_request_bytes=_int("MAX_REQUEST_BYTES", 4 * 1024 * 1024),
            max_event_bytes=_int("MAX_EVENT_BYTES", 256 * 1024),
            max_batch_events=_int("MAX_BATCH_EVENTS", 500),
            event_requests_per_minute=_int("EVENT_REQUESTS_PER_MINUTE", 120),
            enrollment_requests_per_minute=_int("ENROLLMENT_REQUESTS_PER_MINUTE", 10),
            heartbeat_requests_per_minute=_int("HEARTBEAT_REQUESTS_PER_MINUTE", 60),
            dashboard_requests_per_minute=_int("DASHBOARD_REQUESTS_PER_MINUTE", 600),
            rate_limit_max_keys=_int("RATE_LIMIT_MAX_KEYS", 10000),
            retention_days=_int("RETENTION_DAYS", 30),
            retention_interval_seconds=_int("RETENTION_INTERVAL_SECONDS", 3600),
            database_max_mb=_int("DATABASE_MAX_MB", 4096),
            retention_batch_size=_int("RETENTION_BATCH_SIZE", 5000),
            vacuum_enabled=_bool("VACUUM_ENABLED", True),
            vacuum_min_interval_seconds=_int("VACUUM_MIN_INTERVAL_SECONDS", 86400),
            heartbeat_online_seconds=_int("HEARTBEAT_ONLINE_SECONDS", 90),
            heartbeat_degraded_seconds=_int("HEARTBEAT_DEGRADED_SECONDS", 300),
            port_scan_distinct_ports=_int("PORT_SCAN_DISTINCT_PORTS", 15),
            port_scan_window_minutes=_int("PORT_SCAN_WINDOW_MINUTES", 10),
            ssh_bruteforce_threshold=_int("SSH_BRUTEFORCE_THRESHOLD", 8),
            ssh_bruteforce_window_minutes=_int("SSH_BRUTEFORCE_WINDOW_MINUTES", 15),
            geoip_enabled=_bool("GEOIP_ENABLED", True),
            geoip_reload_seconds=_int("GEOIP_RELOAD_SECONDS", 300),
            ip_reputation_enabled=_bool("IP_REPUTATION_ENABLED", False),
            ws_queue_size=_int("WS_QUEUE_SIZE", 200),
            ws_batch_interval_seconds=_float("WS_BATCH_INTERVAL_SECONDS", 1.0),
            ws_batch_max_events=_int("WS_BATCH_MAX_EVENTS", 100),
            ws_max_clients=_int("WS_MAX_CLIENTS", 100),
            enrollment_ttl_hours=_int("ENROLLMENT_TTL_HOURS", 24),
            agent_heartbeat_interval_seconds=_int("AGENT_HEARTBEAT_INTERVAL_SECONDS", 30),
            demo_mode=False,
        )

    def new_dashboard_token(self) -> str:
        """Generate a strong dashboard token (only used by operator CLI)."""
        return secrets.token_urlsafe(48)
