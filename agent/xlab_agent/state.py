"""Persistent, atomic agent collection state (file offsets and journal cursors)."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Optional


class StateStore:
    def __init__(self, state_dir: str) -> None:
        self.directory = Path(state_dir)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / "state.json"
        self._lock = threading.Lock()
        self._data: Dict[str, Any] = {"files": {}, "journald": {}, "stats": {}}
        self._dirty = False
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._data.setdefault("files", {})
                self._data.setdefault("journald", {})
                self._data.setdefault("stats", {})
                if isinstance(raw.get("files"), dict):
                    self._data["files"] = raw["files"]
                if isinstance(raw.get("journald"), dict):
                    self._data["journald"] = raw["journald"]
                if isinstance(raw.get("stats"), dict):
                    self._data["stats"] = raw["stats"]
        except (OSError, ValueError):
            pass

    def save(self) -> None:
        with self._lock:
            if not self._dirty:
                return
            payload = json.dumps(self._data, separators=(",", ":"))
            self.directory.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=".state-", dir=str(self.directory), text=True
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(tmp_name, 0o600)
                os.replace(tmp_name, self.path)
                self._dirty = False
            finally:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._data))

    def restore(self, snapshot: Dict[str, Any]) -> None:
        with self._lock:
            self._data = snapshot
            self._dirty = True

    def get_file(self, path: str) -> Dict[str, Any]:
        with self._lock:
            value = self._data["files"].get(path)
            return dict(value) if isinstance(value, dict) else {}

    def set_file(self, path: str, value: Dict[str, Any]) -> None:
        with self._lock:
            self._data["files"][path] = value
            self._dirty = True

    def get_cursor(self, key: str) -> Optional[str]:
        with self._lock:
            value = self._data["journald"].get(key)
            return str(value) if value else None

    def set_cursor(self, key: str, cursor: str) -> None:
        with self._lock:
            if cursor and self._data["journald"].get(key) != cursor:
                self._data["journald"][key] = cursor
                self._dirty = True

    def increment(self, key: str, amount: int = 1) -> None:
        with self._lock:
            stats = self._data.setdefault("stats", {})
            stats[key] = int(stats.get(key, 0)) + amount
            self._dirty = True
