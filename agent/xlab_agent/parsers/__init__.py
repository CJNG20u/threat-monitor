"""Parser dispatch by configured log format."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional

from ..config import AgentConfig
from .caddy import parse_access_line, parse_runtime_line
from .common import network_set
from .fail2ban import parse_fail2ban_line
from .firewall import parse_firewall_line
from .ssh import parse_ssh_line


def parse_line(
    format_name: str,
    line: str,
    origin_key: str,
    config: AgentConfig,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    if not line or not line.strip():
        return None
    if format_name == "caddy_access":
        return parse_access_line(
            line,
            origin_key,
            network_set(config.trusted_proxies),
            now=now,
        )
    if format_name == "caddy_runtime":
        return parse_runtime_line(line, origin_key, now=now)
    if format_name == "firewall":
        return parse_firewall_line(
            line,
            origin_key,
            configured_engine=config.collectors.firewall_engine,
            now=now,
        )
    if format_name == "ssh":
        return parse_ssh_line(line, origin_key, now=now)
    if format_name == "fail2ban":
        return parse_fail2ban_line(line, origin_key, now=now)
    return None
