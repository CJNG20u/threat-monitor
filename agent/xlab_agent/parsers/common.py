"""Shared parser helpers."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})"
)
ATTACK_PATH_PATTERNS = (
    ".env", ".git/", "wp-login", "xmlrpc", "../", "%2e%2e", "actuator",
    "cgi-bin", "/etc/passwd", "phpmyadmin", "/.aws", "/.ssh", "server-status",
    "/.well-known/security.txt",
)


def parse_syslog_time(line: str, now: Optional[datetime] = None) -> datetime:
    match = SYSLOG_RE.match(line)
    if not match:
        return now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
    current = now or datetime.now().astimezone()
    try:
        parsed = datetime.strptime(
            f"{current.year} {match.group('month')} {match.group('day')} {match.group('clock')}",
            "%Y %b %d %H:%M:%S",
        ).replace(tzinfo=current.tzinfo)
    except ValueError:
        return now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
    # Handle December logs read in January and clock skew.
    if parsed - current > timedelta(days=2):
        parsed = parsed.replace(year=current.year - 1)
    if current - parsed > timedelta(days=330):
        parsed = parsed.replace(year=current.year + 1)
    return parsed.astimezone(timezone.utc)


def parse_datetime(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 10_000_000_000:
            seconds /= 1000.0
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value).strip().strip("[]"))
        return True
    except ValueError:
        return False


def is_public_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def network_set(cidrs: Iterable[str]):
    result = []
    for cidr in cidrs:
        try:
            result.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return result


def trusted_proxy_address(address: str, networks: Sequence[Any]) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in networks)


def resolve_forwarded_ip(
    remote_ip: str,
    forwarded_for: str,
    trusted_proxies: Sequence[Any],
) -> str:
    """Only honor X-Forwarded-For when the direct peer is an explicit proxy.

    Walks right-to-left and returns the first hop that is not itself a trusted
    proxy, preventing an untrusted client from choosing an arbitrary source IP.
    """
    if not trusted_proxies or not trusted_proxy_address(remote_ip, trusted_proxies):
        return remote_ip
    hops = [part.strip() for part in forwarded_for.split(",") if part.strip()]
    for hop in reversed(hops):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            continue
        if not trusted_proxy_address(hop, trusted_proxies):
            return hop
    return remote_ip


def make_event_id(source: str, timestamp: datetime, source_ip: str, port: Any, dedupe: str) -> str:
    material = f"{source}|{iso(timestamp)}|{source_ip}|{port or ''}|{dedupe}"
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()


def header_value(headers: Any, name: str) -> str:
    if not isinstance(headers, dict):
        return ""
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() != target:
            continue
        if isinstance(value, list):
            return ", ".join(str(item) for item in value)
        return str(value)
    return ""


def host_without_port(host: str) -> str:
    if not host:
        return ""
    if host.startswith("["):
        end = host.find("]")
        return host[1:end] if end > 0 else host
    if host.count(":") == 1:
        return host.split(":", 1)[0]
    return host
