"""File tailing and journald cursor collection."""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import AgentConfig
from .parsers import parse_line
from .state import StateStore

logger = logging.getLogger(__name__)

MAX_READ_BYTES_PER_CYCLE = 512 * 1024


class FileTail:
    def __init__(self, path: str, format_name: str) -> None:
        self.path = Path(path)
        self.format_name = format_name
        self.key = str(self.path)

    def read(self, config: AgentConfig, state: StateStore) -> List[Dict[str, Any]]:
        try:
            stat = self.path.stat()
        except OSError:
            return []
        saved = state.get_file(self.key)
        saved_inode = saved.get("inode")
        offset = int(saved.get("offset", 0) or 0)
        partial_b64 = saved.get("partial", "")
        try:
            import base64

            partial = base64.b64decode(partial_b64.encode("ascii")) if partial_b64 else b""
        except (ValueError, TypeError):
            partial = b""
        if saved_inode != stat.st_ino:
            if saved_inode is None and not config.read_from_beginning:
                offset = stat.st_size
            elif saved_inode is None:
                offset = max(0, stat.st_size - max(0, config.initial_lookback_bytes))
            else:
                offset = 0
            partial = b""
        if offset > stat.st_size:
            offset = 0
            partial = b""
        if offset == stat.st_size and not partial:
            state.set_file(self.key, {
                "inode": stat.st_ino, "offset": offset,
                "partial": "", "size": stat.st_size,
            })
            return []
        try:
            with self.path.open("rb") as handle:
                handle.seek(offset)
                data = handle.read(MAX_READ_BYTES_PER_CYCLE)
        except OSError as exc:
            logger.warning("cannot read %s: %s", self.path, exc)
            return []
        if not data:
            return []
        raw = partial + data
        base_offset = max(0, offset - len(partial))
        chunks = raw.split(b"\n")
        if data.endswith(b"\n") and chunks and chunks[-1] == b"":
            chunks.pop()
            next_partial = b""
        else:
            next_partial = chunks.pop() if chunks else b""
        events: List[Dict[str, Any]] = []
        consumed = 0
        capped = False
        for chunk in chunks:
            if len(events) >= config.max_events_per_cycle:
                capped = True
                break
            line = chunk.rstrip(b"\r").decode("utf-8", "replace")
            origin_key = f"file:{stat.st_ino}:{base_offset + consumed}"
            consumed += len(chunk) + 1
            if len(chunk) > config.max_line_bytes:
                logger.warning("skipping oversized log line in %s", self.path)
                continue
            event = parse_line(self.format_name, line, origin_key, config)
            if event:
                event["_collector"] = self.format_name
                events.append(event)
        if capped:
            # Do not advance past unprocessed complete lines; they will be
            # read on the next cycle from a line boundary.
            new_offset = base_offset + consumed
            next_partial = b""
        else:
            new_offset = offset + len(data)
        import base64

        state.set_file(
            self.key,
            {
                "inode": stat.st_ino,
                "offset": new_offset,
                "partial": base64.b64encode(next_partial).decode("ascii"),
                "size": stat.st_size,
            },
        )
        return events


class JournaldSource:
    def __init__(self, unit: str, format_name: str) -> None:
        self.unit = unit
        self.format_name = format_name
        self.key = f"{unit}:{format_name}"
        self._missing_warned = False

    def _message(self, record: Dict[str, Any]) -> str:
        value = record.get("MESSAGE", "")
        if isinstance(value, list):
            try:
                return bytes(value).decode("utf-8", "replace")
            except (TypeError, ValueError):
                return ""
        return str(value)

    def read(self, config: AgentConfig, state: StateStore) -> List[Dict[str, Any]]:
        cursor = state.get_cursor(self.key)
        command = ["journalctl", "--output=json", "--no-pager"]
        if self.unit in {"kernel", "_kernel"}:
            command.append("--dmesg")
        else:
            command.extend(["--unit", self.unit])
        command.append(
            f"--lines={min(config.collectors.journald.max_messages_per_cycle, 1000)}"
        )
        if cursor:
            command.append(f"--after-cursor={cursor}")
        else:
            since_epoch = int(
                datetime.now(timezone.utc).timestamp()
                - config.collectors.journald.lookback_seconds
            )
            command.extend(["--since", f"@{since_epoch}"])
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if completed.returncode != 0 and cursor:
                # Expired journal cursors are possible after journal vacuuming.
                logger.warning(
                    "journald cursor expired/unusable for %s; falling back to lookback window",
                    self.unit,
                )
                fallback = ["journalctl", "--output=json", "--no-pager"]
                if self.unit in {"kernel", "_kernel"}:
                    fallback.append("--dmesg")
                else:
                    fallback.extend(["--unit", self.unit])
                since_epoch = int(
                    datetime.now(timezone.utc).timestamp()
                    - config.collectors.journald.lookback_seconds
                )
                fallback.extend(
                    ["--since", f"@{since_epoch}", f"--lines={min(config.collectors.journald.max_messages_per_cycle, 1000)}"]
                )
                completed = subprocess.run(
                    fallback, capture_output=True, text=True, timeout=15, check=False
                )
                cursor = None
        except FileNotFoundError:
            if not self._missing_warned:
                logger.warning("journalctl not available; journald collector disabled")
                self._missing_warned = True
            return []
        except subprocess.TimeoutExpired:
            logger.warning("journalctl timed out for unit %s", self.unit)
            return []
        if completed.returncode != 0:
            logger.debug("journalctl %s returned %s", self.unit, completed.returncode)
            return []
        events: List[Dict[str, Any]] = []
        for line in completed.stdout.splitlines():
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if not isinstance(record, dict):
                continue
            cursor_value = str(record.get("__CURSOR") or "")
            realtime = record.get("__REALTIME_TIMESTAMP")
            try:
                timestamp = datetime.fromtimestamp(int(realtime) / 1_000_000, tz=timezone.utc)
            except (TypeError, ValueError, OSError):
                timestamp = datetime.now(timezone.utc)
            message = self._message(record).strip()
            if not message:
                if cursor_value:
                    state.set_cursor(self.key, cursor_value)
                continue
            origin_key = f"journal:{self.unit}:{cursor_value or int(timestamp.timestamp() * 1_000_000)}"
            if self.format_name == "caddy_runtime":
                # Caddy JSON logs may arrive wrapped inside journald MESSAGE.
                event = parse_line(self.format_name, message, origin_key, config, now=timestamp)
            elif self.format_name == "fail2ban":
                event = parse_line(self.format_name, message, origin_key, config, now=timestamp)
            else:
                event = parse_line(self.format_name, message, origin_key, config, now=timestamp)
            if event:
                event["_collector"] = self.format_name
                events.append(event)
            if cursor_value:
                state.set_cursor(self.key, cursor_value)
            if len(events) >= config.max_events_per_cycle:
                break
        return events


def build_sources(config: AgentConfig) -> List[Any]:
    sources: List[Any] = []
    collectors = config.collectors
    for path in collectors.caddy_access_files:
        sources.append(FileTail(path, "caddy_access"))
    for path in collectors.caddy_runtime_files:
        sources.append(FileTail(path, "caddy_runtime"))
    for path in collectors.firewall_files:
        sources.append(FileTail(path, "firewall"))
    for path in collectors.ssh_auth_files:
        sources.append(FileTail(path, "ssh"))
    if collectors.fail2ban_log:
        sources.append(FileTail(collectors.fail2ban_log, "fail2ban"))
    journald = collectors.journald
    if journald.enabled:
        for unit in journald.caddy_units:
            sources.append(JournaldSource(unit, "caddy_runtime"))
        for unit in journald.ssh_units:
            sources.append(JournaldSource(unit, "ssh"))
        for unit in journald.firewall_units:
            sources.append(JournaldSource(unit, "firewall"))
        for unit in journald.fail2ban_units:
            sources.append(JournaldSource(unit, "fail2ban"))
    return sources


def collect_once(
    config: AgentConfig, state: StateStore, sources: Optional[List[Any]] = None
) -> List[Dict[str, Any]]:
    sources = sources or build_sources(config)
    events: List[Dict[str, Any]] = []
    for source in sources:
        remaining = config.max_events_per_cycle - len(events)
        if remaining <= 0:
            break
        # Sources return at most max_events_per_cycle; the limit above is
        # enforced again by the caller's queue.
        events.extend(source.read(config, state))
    # The caller persists checkpoints only after events are committed to the
    # durable local queue. Never advance state before that commit.
    return events


def collector_health(
    config: AgentConfig,
    sources: List[Any],
    last_event: Optional[Dict[str, float]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Report configuration and availability for each telemetry class."""
    grouped: Dict[str, Dict[str, Any]] = {}

    def add(name: str, configured: bool, active: bool, detail: str) -> None:
        entry = grouped.setdefault(
            name, {"configured": False, "active": True, "detail": "", "sources": 0}
        )
        if configured:
            entry["configured"] = True
            entry["sources"] += 1
            entry["active"] = entry["active"] and active
            if detail:
                entry["detail"] = detail

    for source in sources:
        if isinstance(source, FileTail):
            try:
                exists = source.path.exists()
                readable = exists and os.access(source.path, os.R_OK)
            except OSError:
                exists = readable = False
            detail = ""
            if not exists:
                detail = f"missing log file {source.path}"
            elif not readable:
                detail = f"log file not readable {source.path}"
            add(source.format_name, True, readable, detail)
        elif isinstance(source, JournaldSource):
            available = shutil.which("journalctl") is not None
            active = available
            detail = "" if available else "journalctl is not installed"
            if available and source.unit not in {"kernel", "_kernel"}:
                try:
                    completed = subprocess.run(
                        ["systemctl", "is-active", "--quiet", source.unit],
                        timeout=3,
                        check=False,
                        capture_output=True,
                    )
                    active = completed.returncode == 0
                    if not active:
                        detail = f"journald unit {source.unit} is not active"
                except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
                    detail = "service state could not be checked"
            add(source.format_name, True, active, detail)
    for name in ("caddy_access", "caddy_runtime", "firewall", "ssh", "fail2ban"):
        grouped.setdefault(
            name, {"configured": False, "active": False, "detail": "not configured", "sources": 0}
        )
        if last_event and last_event.get(name):
            grouped[name]["last_event_at"] = datetime.fromtimestamp(
                last_event[name], tz=timezone.utc
            ).isoformat().replace("+00:00", "Z")
    grouped["caddy_access"]["mtls_success_monitoring"] = bool(
        config.collectors.caddy_mtls_success_monitoring
    )
    grouped["caddy_access"]["mtls_missing_monitoring"] = bool(
        config.collectors.caddy_mtls_missing_monitoring
    )
    grouped["caddy_runtime"]["mtls_rejection_monitoring"] = bool(
        config.collectors.caddy_mtls_rejection_monitoring
    )
    return grouped
