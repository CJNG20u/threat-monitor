"""Agent configuration loading and validation."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None  # type: ignore


class ConfigError(ValueError):
    pass


@dataclass
class JournaldConfig:
    enabled: bool = True
    caddy_units: List[str] = field(default_factory=lambda: ["caddy.service"])
    ssh_units: List[str] = field(default_factory=lambda: ["ssh.service", "sshd.service"])
    firewall_units: List[str] = field(default_factory=list)
    fail2ban_units: List[str] = field(default_factory=lambda: ["fail2ban.service"])
    lookback_seconds: int = 300
    max_messages_per_cycle: int = 200


@dataclass
class CollectorsConfig:
    caddy_access_files: List[str] = field(default_factory=lambda: ["/var/log/caddy/access.json"])
    caddy_runtime_files: List[str] = field(default_factory=list)
    caddy_mtls_success_monitoring: bool = False
    caddy_mtls_missing_monitoring: bool = False
    caddy_mtls_rejection_monitoring: bool = False
    firewall_files: List[str] = field(default_factory=lambda: ["/var/log/ufw.log"])
    firewall_engine: str = "auto"
    ssh_auth_files: List[str] = field(default_factory=lambda: ["/var/log/auth.log"])
    fail2ban_log: str = "/var/log/fail2ban.log"
    journald: JournaldConfig = field(default_factory=JournaldConfig)


@dataclass
class ResourceLimits:
    max_cpu_percent: float = 10.0
    max_memory_mb: int = 128


@dataclass
class DetectionConfig:
    port_scan_distinct_ports: int = 15
    port_scan_window_seconds: int = 600
    ssh_bruteforce_threshold: int = 8
    ssh_bruteforce_window_seconds: int = 900


@dataclass
class AgentConfig:
    server_url: str = ""
    server_id: str = ""
    token_file: str = "/etc/xlab-agent/agent.token"
    state_dir: str = "/var/lib/xlab-agent"
    poll_interval_seconds: float = 2.0
    batch_size: int = 100
    batch_interval_seconds: float = 5.0
    heartbeat_interval_seconds: int = 30
    request_timeout_seconds: int = 20
    queue_max_events: int = 10000
    queue_max_bytes: int = 50 * 1024 * 1024
    max_quarantine_events: int = 1000
    max_quarantine_bytes: int = 10 * 1024 * 1024
    max_events_per_cycle: int = 500
    max_event_bytes: int = 256 * 1024
    max_line_bytes: int = 65536
    read_from_beginning: bool = False
    initial_lookback_bytes: int = 1024 * 1024
    tls_ca_file: str = ""
    tls_client_cert_file: str = ""
    tls_client_key_file: str = ""
    allow_insecure_http: bool = False
    trusted_proxies: List[str] = field(
        default_factory=lambda: ["127.0.0.1/32", "::1/128"]
    )
    collectors: CollectorsConfig = field(default_factory=CollectorsConfig)
    resource_limits: ResourceLimits = field(default_factory=ResourceLimits)
    detection: DetectionConfig = field(default_factory=DetectionConfig)

    def validate(self) -> None:
        if not self.server_url:
            raise ConfigError("server_url is required")
        parts = urlsplit(self.server_url)
        if parts.scheme not in {"https", "http"} or not parts.netloc:
            raise ConfigError("server_url must be an absolute https:// URL")
        if parts.username or parts.password:
            raise ConfigError("server_url must not contain credentials")
        if parts.query or parts.fragment:
            raise ConfigError("server_url must not contain query strings or fragments")
        if parts.scheme == "http":
            if not self.allow_insecure_http:
                raise ConfigError(
                    "Plain HTTP is refused. Use HTTPS (with a private CA if needed) "
                    "or explicitly set allow_insecure_http for a loopback/WireGuard host."
                )
            host = parts.hostname or ""
            try:
                address = ipaddress.ip_address(host)
                if not (address.is_loopback or address.is_private):
                    raise ConfigError("allow_insecure_http is limited to private or loopback hosts")
            except ValueError:
                if host not in {"localhost"}:
                    raise ConfigError(
                        "allow_insecure_http is limited to private IPs or localhost"
                    )
        if self.batch_size < 1 or self.batch_size > 500:
            raise ConfigError("batch_size must be between 1 and 500")
        if self.batch_size > self.max_events_per_cycle:
            raise ConfigError("max_events_per_cycle must be >= batch_size")
        if self.queue_max_events < 100:
            raise ConfigError("queue_max_events must be >= 100")
        if self.max_event_bytes < 1024 or self.max_event_bytes > self.max_line_bytes * 8:
            raise ConfigError("max_event_bytes is outside the supported range")
        if self.initial_lookback_bytes < 0:
            raise ConfigError("initial_lookback_bytes must be >= 0")
        if self.poll_interval_seconds < 0.5:
            raise ConfigError("poll_interval_seconds must be >= 0.5")
        if self.heartbeat_interval_seconds < 10:
            raise ConfigError("heartbeat_interval_seconds must be >= 10")
        if self.collectors.firewall_engine not in {"auto", "ufw", "nftables", "iptables", "netfilter"}:
            raise ConfigError("collectors.firewall_engine is invalid")
        if bool(self.tls_client_cert_file) != bool(self.tls_client_key_file):
            raise ConfigError(
                "tls_client_cert_file and tls_client_key_file must be set together"
            )
        for cidr in self.trusted_proxies:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise ConfigError(f"invalid trusted proxy network: {cidr}") from exc

    @property
    def token_path(self) -> Path:
        return Path(self.token_file)


def _as_list(value: Any, default: List[str]) -> List[str]:
    if value is None:
        return list(default)
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if str(item).strip()]
    raise ConfigError("expected a string or list of strings")


def load_config(path: str | Path) -> AgentConfig:
    if yaml is None:
        raise ConfigError("PyYAML is required (install python3-yaml)")
    config_path = Path(path)
    if not config_path.exists():
        raise ConfigError(f"configuration file not found: {config_path}")
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("configuration root must be a mapping")

    collectors_raw = raw.get("collectors") or {}
    journald_raw = collectors_raw.get("journald") or {}
    resource_raw = raw.get("resource_limits") or {}
    detection_raw = raw.get("detection") or {}

    config = AgentConfig(
        server_url=str(raw.get("server_url") or "").rstrip("/"),
        server_id=str(raw.get("server_id") or ""),
        token_file=str(raw.get("token_file") or "/etc/xlab-agent/agent.token"),
        state_dir=str(raw.get("state_dir") or "/var/lib/xlab-agent"),
        poll_interval_seconds=float(raw.get("poll_interval_seconds", 2.0)),
        batch_size=int(raw.get("batch_size", 100)),
        batch_interval_seconds=float(raw.get("batch_interval_seconds", 5.0)),
        heartbeat_interval_seconds=int(raw.get("heartbeat_interval_seconds", 30)),
        request_timeout_seconds=int(raw.get("request_timeout_seconds", 20)),
        queue_max_events=int(raw.get("queue_max_events", 10000)),
        queue_max_bytes=int(raw.get("queue_max_bytes", 50 * 1024 * 1024)),
        max_quarantine_events=int(raw.get("max_quarantine_events", 1000)),
        max_quarantine_bytes=int(raw.get("max_quarantine_bytes", 10 * 1024 * 1024)),
        max_events_per_cycle=int(raw.get("max_events_per_cycle", 500)),
        max_event_bytes=int(raw.get("max_event_bytes", 256 * 1024)),
        max_line_bytes=int(raw.get("max_line_bytes", 65536)),
        read_from_beginning=bool(raw.get("read_from_beginning", False)),
        initial_lookback_bytes=int(raw.get("initial_lookback_bytes", 1024 * 1024)),
        tls_ca_file=str(raw.get("tls_ca_file") or ""),
        tls_client_cert_file=str(raw.get("tls_client_cert_file") or ""),
        tls_client_key_file=str(raw.get("tls_client_key_file") or ""),
        allow_insecure_http=bool(raw.get("allow_insecure_http", False)),
        trusted_proxies=_as_list(
            raw.get("trusted_proxies"), ["127.0.0.1/32", "::1/128"]
        ),
        collectors=CollectorsConfig(
            caddy_access_files=_as_list(
                collectors_raw.get("caddy_access_files"), ["/var/log/caddy/access.json"]
            ),
            caddy_runtime_files=_as_list(collectors_raw.get("caddy_runtime_files"), []),
            caddy_mtls_success_monitoring=bool(
                collectors_raw.get("caddy_mtls_success_monitoring", False)
            ),
            caddy_mtls_missing_monitoring=bool(
                collectors_raw.get("caddy_mtls_missing_monitoring", False)
            ),
            caddy_mtls_rejection_monitoring=bool(
                collectors_raw.get("caddy_mtls_rejection_monitoring", False)
            ),
            firewall_files=_as_list(
                collectors_raw.get("firewall_files"), ["/var/log/ufw.log"]
            ),
            firewall_engine=str(collectors_raw.get("firewall_engine") or "auto"),
            ssh_auth_files=_as_list(
                collectors_raw.get("ssh_auth_files"), ["/var/log/auth.log"]
            ),
            fail2ban_log=str(collectors_raw.get("fail2ban_log") or ""),
            journald=JournaldConfig(
                enabled=bool(journald_raw.get("enabled", True)),
                caddy_units=_as_list(journald_raw.get("caddy_units"), ["caddy.service"]),
                ssh_units=_as_list(journald_raw.get("ssh_units"), ["ssh.service", "sshd.service"]),
                firewall_units=_as_list(journald_raw.get("firewall_units"), []),
                fail2ban_units=_as_list(journald_raw.get("fail2ban_units"), ["fail2ban.service"]),
                lookback_seconds=int(journald_raw.get("lookback_seconds", 300)),
                max_messages_per_cycle=int(journald_raw.get("max_messages_per_cycle", 200)),
            ),
        ),
        resource_limits=ResourceLimits(
            max_cpu_percent=float(resource_raw.get("max_cpu_percent", 10.0)),
            max_memory_mb=int(resource_raw.get("max_memory_mb", 128)),
        ),
        detection=DetectionConfig(
            port_scan_distinct_ports=int(detection_raw.get("port_scan_distinct_ports", 15)),
            port_scan_window_seconds=int(detection_raw.get("port_scan_window_seconds", 600)),
            ssh_bruteforce_threshold=int(detection_raw.get("ssh_bruteforce_threshold", 8)),
            ssh_bruteforce_window_seconds=int(detection_raw.get("ssh_bruteforce_window_seconds", 900)),
        ),
    )
    config.validate()
    return config
