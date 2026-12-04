"""Configuration management for the xLab Threat Monitor backend.

All runtime configuration is provided through environment variables so the
service works identically in Docker Compose and bare-metal deployments.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

APP_VERSION = "1.0.0"


def _env(name: str, default: str) -> str:
    value = os.environ.get(name)
    return default if value is None or value == "" else value


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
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


@dataclass(frozen=True)
class Settings:
    app_name: str = "xLab Threat Monitor"
    version: str = APP_VERSION
    environment: str = "production"
    public_url: str = ""
    host: str = "0.0.0.0"
    port: int = 8000
    log_level: str = "INFO"

    data_dir: Path = Path("/data")
    db_path: Path = Path("/data/db/threat-monitor.db")
    geoip_dir: Path = Path("/data/geoip")

    # Dashboard authentication. trusted_proxy is the recommended mTLS mode:
    # Caddy injects an identity header and the frontend Nginx forwards it.
    dashboard_auth_mode: str = "trusted_proxy"  # trusted_proxy | token | disabled
    dashboard_api_token: str = ""
    dashboard_identity_header: str = "X-Xlab-User"
    dashboard_proxy_secret: str = ""
    trusted_proxy_cidrs: List[str] = field(
        default_factory=lambda: ["127.0.0.1/32", "::1/128", "172.16.0.0/12"]
    )
    allowed_origins: List[str] = field(default_factory=list)
    ws_allowed_origins: List[str] = field(default_factory=list)

    max_request_bytes: int = 4 * 1024 * 1024
    max_batch_events: int = 500
    event_requests_per_minute: int = 120
    enrollment_requests_per_minute: int = 10
    heartbeat_requests_per_minute: int = 60

    retention_days: int = 30
    retention_interval_seconds: int = 3600
    database_max_mb: int = 4096
    retention_batch_size: int = 5000

    heartbeat_online_seconds: int = 90
    heartbeat_degraded_seconds: int = 300

    port_scan_distinct_ports: int = 15
    port_scan_window_minutes: int = 10
    ssh_bruteforce_threshold: int = 8
    ssh_bruteforce_window_minutes: int = 15

    geoip_enabled: bool = True
    ip_reputation_enabled: bool = False

    ws_queue_size: int = 200
    ws_batch_interval_seconds: float = 1.0
    ws_batch_max_events: int = 100

    enrollment_ttl_hours: int = 24
    agent_heartbeat_interval_seconds: int = 30
    trust_forwarded_for: bool = False

    demo_mode: bool = False

    def __post_init__(self) -> None:
        if self.dashboard_auth_mode not in {"trusted_proxy", "token", "disabled"}:
            raise ValueError("DASHBOARD_AUTH_MODE must be trusted_proxy, token or disabled")
        if self.dashboard_auth_mode == "token" and not self.dashboard_api_token:
            raise ValueError("DASHBOARD_API_TOKEN is required when DASHBOARD_AUTH_MODE=token")
        if self.dashboard_auth_mode == "disabled" and self.environment.lower() == "production":
            raise ValueError(
                "DASHBOARD_AUTH_MODE=disabled is refused in production. "
                "Use trusted_proxy or token."
            )
        if self.retention_days < 1:
            raise ValueError("RETENTION_DAYS must be >= 1")
        if self.max_batch_events < 1 or self.max_batch_events > 5000:
            raise ValueError("MAX_BATCH_EVENTS must be between 1 and 5000")

    @property
    def secure_cookie(self) -> bool:
        return self.environment.lower() == "production"

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir = Path(_env("DATA_DIR", "/data"))
        db_path = Path(_env("DATABASE_PATH", str(data_dir / "db" / "threat-monitor.db")))
        geoip_dir = Path(_env("GEOIP_DIR", str(data_dir / "geoip")))
        token = _env("DASHBOARD_API_TOKEN", "")
        if not token:
            # A generated token is never logged. Token mode requires an
            # explicit value; trusted_proxy mode does not use it.
            token = ""
        return cls(
            environment=_env("ENVIRONMENT", "production"),
            public_url=_env("PUBLIC_URL", "").rstrip("/"),
            host=_env("BACKEND_HOST", "0.0.0.0"),
            port=_int("BACKEND_PORT", 8000),
            log_level=_env("LOG_LEVEL", "INFO").upper(),
            data_dir=data_dir,
            db_path=db_path,
            geoip_dir=geoip_dir,
            dashboard_auth_mode=_env("DASHBOARD_AUTH_MODE", "trusted_proxy").lower(),
            dashboard_api_token=token,
            dashboard_identity_header=_env("DASHBOARD_IDENTITY_HEADER", "X-Xlab-User"),
            dashboard_proxy_secret=_env("DASHBOARD_PROXY_SECRET", ""),
            trusted_proxy_cidrs=_list(
                "TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128,172.16.0.0/12"
            ),
            allowed_origins=_list("ALLOWED_ORIGINS", ""),
            ws_allowed_origins=_list("WS_ALLOWED_ORIGINS", ""),
            max_request_bytes=_int("MAX_REQUEST_BYTES", 4 * 1024 * 1024),
            max_batch_events=_int("MAX_BATCH_EVENTS", 500),
            event_requests_per_minute=_int("EVENT_REQUESTS_PER_MINUTE", 120),
            enrollment_requests_per_minute=_int("ENROLLMENT_REQUESTS_PER_MINUTE", 10),
            heartbeat_requests_per_minute=_int("HEARTBEAT_REQUESTS_PER_MINUTE", 60),
            retention_days=_int("RETENTION_DAYS", 30),
            retention_interval_seconds=_int("RETENTION_INTERVAL_SECONDS", 3600),
            database_max_mb=_int("DATABASE_MAX_MB", 4096),
            retention_batch_size=_int("RETENTION_BATCH_SIZE", 5000),
            heartbeat_online_seconds=_int("HEARTBEAT_ONLINE_SECONDS", 90),
            heartbeat_degraded_seconds=_int("HEARTBEAT_DEGRADED_SECONDS", 300),
            port_scan_distinct_ports=_int("PORT_SCAN_DISTINCT_PORTS", 15),
            port_scan_window_minutes=_int("PORT_SCAN_WINDOW_MINUTES", 10),
            ssh_bruteforce_threshold=_int("SSH_BRUTEFORCE_THRESHOLD", 8),
            ssh_bruteforce_window_minutes=_int("SSH_BRUTEFORCE_WINDOW_MINUTES", 15),
            geoip_enabled=_bool("GEOIP_ENABLED", True),
            ip_reputation_enabled=_bool("IP_REPUTATION_ENABLED", False),
            ws_queue_size=_int("WS_QUEUE_SIZE", 200),
            ws_batch_interval_seconds=_float("WS_BATCH_INTERVAL_SECONDS", 1.0),
            ws_batch_max_events=_int("WS_BATCH_MAX_EVENTS", 100),
            enrollment_ttl_hours=_int("ENROLLMENT_TTL_HOURS", 24),
            agent_heartbeat_interval_seconds=_int("AGENT_HEARTBEAT_INTERVAL_SECONDS", 30),
            trust_forwarded_for=_bool("TRUST_FORWARDED_FOR", False),
            demo_mode=False,
        )

    def new_dashboard_token(self) -> str:
        """Generate a strong dashboard token (only used by operator CLI)."""
        return secrets.token_urlsafe(32)
