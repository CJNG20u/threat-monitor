"""Optional Fail2Ban log parsing (bans/unbans only; no configuration changes)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from ..redact import redact
from .common import iso, make_event_id, valid_ip

F2B_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:,\d+)?)\s+"
    r"\S+\s+\S+\s+\[(?P<jail>[^\]]+)\]\s+"
    r"(?P<action>Ban|Unban|Restore Ban)\s+(?P<ip>[0-9a-fA-F:.]+)",
    re.IGNORECASE,
)
F2B_JOURNAL_RE = re.compile(
    r"\[(?P<jail>[^\]]+)\]\s+(?P<action>Ban|Unban|Restore Ban)\s+(?P<ip>[0-9a-fA-F:.]+)",
    re.IGNORECASE,
)


def _parse_ts(value: str) -> datetime:
    cleaned = value.replace(",", ".")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            parsed = datetime.strptime(cleaned, fmt)
            return parsed.astimezone().astimezone(timezone.utc)
        except ValueError:
            continue
    return datetime.now(timezone.utc)


def parse_fail2ban_line(
    line: str,
    origin_key: str,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    match = F2B_RE.search(line)
    if match:
        timestamp = _parse_ts(match.group("ts"))
    else:
        match = F2B_JOURNAL_RE.search(line)
        if not match:
            return None
        timestamp = now or datetime.now(timezone.utc)
    source_ip = match.group("ip")
    if not valid_ip(source_ip):
        return None
    jail = match.group("jail").strip()
    action_word = match.group("action").lower()
    banned = action_word in {"ban", "restore ban"}
    classification = "Fail2Ban ban" if banned else "Fail2Ban unban"
    action = "blocked" if banned else "info"
    dedupe = f"f2b:{action_word}:{jail}:{source_ip}:{timestamp.strftime('%Y-%m-%dT%H:%M:%S')}"
    return {
        "event_id": make_event_id("Fail2Ban", timestamp, source_ip, None, dedupe),
        "timestamp": iso(timestamp),
        "source": "Fail2Ban",
        "classification": classification,
        "action": action,
        "source_ip": source_ip,
        "protocol": "TCP",
        "jail": jail,
        "rule_id": jail,
        "ban_action": "ban" if banned else "unban",
        "auth_outcome": "ban" if banned else "unban",
        "policy_reason": f"fail2ban:{action_word}",
        "log_evidence": f"Fail2Ban {action_word} for {source_ip} in jail {jail}",
        "raw_log_summary": redact(line, 600),
        "dedupe_key": origin_key,
    }
