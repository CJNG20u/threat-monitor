"""Linux firewall log parsing for UFW, nftables, iptables and netfilter."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, Optional

from ..redact import redact, sanitize
from .common import iso, make_event_id, parse_syslog_time, valid_ip

KV_RE = re.compile(r"\b([A-Z][A-Z0-9_]*)=(\"[^\"]*\"|'[^']*'|\S+)")
PREFIX_RE = re.compile(r"\[(UFW[^\]]*|IPTABLES[^\]]*|NFT[^\]]*)\]", re.IGNORECASE)
PREFIX_TEXT_RE = re.compile(r"\b(xlab-[A-Za-z0-9_.:-]+)", re.IGNORECASE)
IP_RE = re.compile(r"^[0-9a-fA-F:.]+$")


def _clean_value(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        return value[1:-1]
    return value


def _int_or_none(value: Optional[str]) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _detect_engine(line: str, configured: str) -> str:
    if configured and configured != "auto":
        return configured
    lowered = line.lower()
    if "ufw" in lowered:
        return "ufw"
    if "nft" in lowered:
        return "nftables"
    if "iptables" in lowered:
        return "iptables"
    return "netfilter"


def _detect_action(line: str) -> tuple[str, str, str]:
    """Return (classification, action, policy detail) based only on explicit evidence."""
    upper = line.upper()
    prefix_match = PREFIX_RE.search(line)
    prefix = prefix_match.group(1).upper() if prefix_match else ""
    if "UFW BLOCK" in upper or "UFW LIMIT BLOCK" in upper or "UFW LIMIT" in prefix:
        return "Firewall blocked connection", "blocked", "ufw_block"
    if "UFW ALLOW" in upper:
        return "Allowed connection", "allowed", "ufw_allow"
    if "UFW AUDIT" in upper:
        return "Unknown activity", "info", "ufw_audit"
    if re.search(r"\bREJECT\b", upper):
        return "Firewall blocked connection", "blocked", "reject"
    if re.search(r"\bDROP\b", upper) or re.search(r"\bDENY\b", upper):
        return "Firewall blocked connection", "blocked", "drop"
    if re.search(r"\bACCEPT\b", upper) or re.search(r"\bALLOW\b", upper):
        return "Allowed connection", "allowed", "accept"
    return "Unknown activity", "info", "unknown"


def parse_firewall_line(
    line: str,
    origin_key: str,
    configured_engine: str = "auto",
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    values = {key: _clean_value(value) for key, value in KV_RE.findall(line)}
    source_ip = values.get("SRC") or ""
    destination_ip = values.get("DST") or ""
    if not source_ip or not valid_ip(source_ip):
        return None
    if destination_ip and not valid_ip(destination_ip):
        destination_ip = ""
    protocol = sanitize(values.get("PROTO"), 8).upper() or "TCP"
    if protocol == "ICMPV6":
        protocol = "ICMPv6"
    if protocol not in {"TCP", "UDP", "ICMP", "ICMPv6"}:
        protocol = "TCP"
    source_port = _int_or_none(values.get("SPT"))
    destination_port = _int_or_none(values.get("DPT"))
    classification, action, policy = _detect_action(line)
    prefix_match = PREFIX_RE.search(line)
    text_prefix = PREFIX_TEXT_RE.search(line)
    rule_id = (
        prefix_match.group(1).strip()
        if prefix_match
        else (text_prefix.group(1) if text_prefix else None)
    )
    engine = _detect_engine(line, configured_engine)
    timestamp = parse_syslog_time(line, now)
    evidence = (
        f"{classification}: {protocol} {source_ip}:{source_port or '*'} -> "
        f"{destination_ip or '*'}:{destination_port or '*'} "
        f"interface={values.get('IN') or 'unknown'} policy={policy}"
    )
    content_key = (
        f"fw:{classification}:{protocol}:{source_ip}:{source_port}:{destination_ip}:"
        f"{destination_port}:{rule_id or ''}:{values.get('IN') or ''}"
    )
    event = {
        "event_id": make_event_id("Linux firewall", timestamp, source_ip, destination_port, content_key),
        "timestamp": iso(timestamp),
        "source": "Linux firewall",
        "classification": classification,
        "action": action,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip or None,
        "destination_port": destination_port,
        "protocol": protocol if protocol in {"TCP", "UDP", "ICMP", "ICMPv6"} else "TCP",
        "firewall_engine": engine,
        "network_interface": sanitize(values.get("IN"), 64) or None,
        "rule_id": sanitize(rule_id, 256) or None,
        "policy_reason": policy,
        "log_evidence": evidence,
        "raw_log_summary": redact(line, 600),
        "dedupe_key": origin_key,
    }
    return {key: value for key, value in event.items() if value is not None}
