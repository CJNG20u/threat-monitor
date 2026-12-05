"""OpenSSH auth log parsing. Never collects passwords or keys."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, Optional

from ..redact import redact, sanitize
from .common import iso, make_event_id, parse_syslog_time, valid_ip

FROM_RE = re.compile(
    r"\bfrom\s+(?P<ip>\[?[0-9a-fA-F:.]+\]?)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
FAILED_RE = re.compile(
    r"Failed\s+(?P<method>password|publickey|keyboard-interactive)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\[?[0-9a-fA-F:.]+\]?)"
    r"(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>password|publickey|keyboard-interactive)\s+for\s+"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\[?[0-9a-fA-F:.]+\]?)"
    r"(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
MAX_ATTEMPTS_RE = re.compile(
    r"maximum authentication attempts exceeded for\s+(?:invalid user\s+)?(?P<user>\S+)"
    r"\s+from\s+(?P<ip>\[?[0-9a-fA-F:.]+\]?)",
    re.IGNORECASE,
)
PAM_RE = re.compile(
    r"authentication failure;.*?(?:rhost=(?P<ip>[0-9a-fA-F:.]+))?.*?(?:user=(?P<user>\S+))?",
    re.IGNORECASE,
)
CONNECTION_RE = re.compile(
    r"(?:Connection closed|Connection reset|Disconnected) by\s+"
    r"(?:authenticating user\s+(?P<user>\S+)\s+)?(?P<ip>\[?[0-9a-fA-F:.]+\])"
    r"(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)


def _method(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    value = value.lower()
    if value in {"password", "publickey", "keyboard-interactive"}:
        return value
    return None


def parse_ssh_line(
    line: str,
    origin_key: str,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    if "sshd" not in line.lower() and "pam_unix" not in line.lower():
        # auth.log may include CRON/sudo lines; ignore them.
        if not any(token in line for token in ("Failed password", "Accepted ")):
            return None
    timestamp = parse_syslog_time(line, now)
    match = FAILED_RE.search(line)
    if match:
        source_ip = match.group("ip").strip("[]")
        if not valid_ip(source_ip):
            return None
        username = sanitize(match.group("user"), 256)
        method = _method(match.group("method"))
        dedupe = f"ssh-fail:{source_ip}:{username}:{method}:{timestamp.strftime('%Y-%m-%dT%H:%M:%S')}"
        return {
            "event_id": make_event_id("SSH", timestamp, source_ip, 22, dedupe),
            "timestamp": iso(timestamp),
            "source": "SSH",
            "classification": "SSH authentication failure",
            "action": "suspicious",
            "source_ip": source_ip,
            "destination_port": 22,
            "protocol": "SSH",
            "username": username,
            "auth_method": method,
            "auth_outcome": "failure",
            "policy_reason": "invalid_user" if "invalid user" in line.lower() else "failed_auth",
            "log_evidence": f"SSH {method or 'authentication'} failure for user {username or 'unknown'}",
            "raw_log_summary": redact(line, 600),
        }
    match = ACCEPTED_RE.search(line)
    if match:
        source_ip = match.group("ip").strip("[]")
        if not valid_ip(source_ip):
            return None
        username = sanitize(match.group("user"), 256)
        method = _method(match.group("method"))
        dedupe = f"ssh-ok:{source_ip}:{username}:{method}:{timestamp.strftime('%Y-%m-%dT%H:%M:%S')}"
        return {
            "event_id": make_event_id("SSH", timestamp, source_ip, 22, dedupe),
            "timestamp": iso(timestamp),
            "source": "SSH",
            "classification": "Successful authentication",
            "action": "allowed",
            "source_ip": source_ip,
            "destination_port": 22,
            "protocol": "SSH",
            "username": username,
            "auth_method": method,
            "auth_outcome": "success",
            "log_evidence": f"SSH {method or 'authentication'} accepted for user {username or 'unknown'}",
            "raw_log_summary": redact(line, 600),
        }
    match = MAX_ATTEMPTS_RE.search(line)
    if match:
        source_ip = match.group("ip").strip("[]")
        if not valid_ip(source_ip):
            return None
        username = sanitize(match.group("user"), 256)
        dedupe = f"ssh-max:{source_ip}:{username}:{timestamp.strftime('%Y-%m-%dT%H:%M:%S')}"
        return {
            "event_id": make_event_id("SSH", timestamp, source_ip, 22, dedupe),
            "timestamp": iso(timestamp),
            "source": "SSH",
            "classification": "SSH authentication failure",
            "action": "suspicious",
            "source_ip": source_ip,
            "destination_port": 22,
            "protocol": "SSH",
            "username": username,
            "auth_outcome": "failure",
            "policy_reason": "max_attempts",
            "log_evidence": "SSH maximum authentication attempts exceeded",
            "raw_log_summary": redact(line, 600),
        }
    if "authentication failure" in line.lower() and "pam_unix" in line.lower():
        ip_match = re.search(r"rhost=([0-9a-fA-F:.]+)", line)
        user_match = re.search(r"user=(\S+)", line)
        if ip_match:
            source_ip = ip_match.group(1)
            if not valid_ip(source_ip):
                return None
            username = sanitize(user_match.group(1), 256) if user_match else None
            dedupe = f"ssh-pam:{source_ip}:{username}:{timestamp.strftime('%Y-%m-%dT%H:%M:%S')}"
            return {
                "event_id": make_event_id("SSH", timestamp, source_ip, 22, dedupe),
                "timestamp": iso(timestamp),
                "source": "SSH",
                "classification": "SSH authentication failure",
                "action": "suspicious",
                "source_ip": source_ip,
                "destination_port": 22,
                "protocol": "SSH",
                "username": username,
                "auth_outcome": "failure",
                "policy_reason": "pam_failure",
                "log_evidence": "PAM SSH authentication failure",
                "raw_log_summary": redact(line, 600),
            }
    match = CONNECTION_RE.search(line)
    if match:
        source_ip = match.group("ip").strip("[]")
        if not valid_ip(source_ip):
            return None
        username = sanitize(match.group("user"), 256) if match.group("user") else None
        dedupe = f"ssh-conn:{source_ip}:{username}:{timestamp.strftime('%Y-%m-%dT%H:%M:%S')}"
        return {
            "event_id": make_event_id("SSH", timestamp, source_ip, 22, dedupe),
            "timestamp": iso(timestamp),
            "source": "SSH",
            "classification": "Unknown activity",
            "action": "info",
            "source_ip": source_ip,
            "destination_port": 22,
            "protocol": "SSH",
            "username": username,
            "policy_reason": "connection_closed",
            "log_evidence": "SSH connection closed/reset (no authentication conclusion)",
            "raw_log_summary": redact(line, 600),
        }
    return None
