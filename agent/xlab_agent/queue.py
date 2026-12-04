"""Bounded persistent SQLite queue and quarantine for agent telemetry.

Accepted events remain in the durable queue until the backend acknowledges
them. Permanently rejected events are moved to a bounded local quarantine so
one malformed record cannot block valid telemetry or be silently lost.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


class PersistentQueue:
    def __init__(
        self,
        state_dir: str,
        max_events: int = 10000,
        max_bytes: int = 50 * 1024 * 1024,
        max_quarantine_events: int = 1000,
        max_quarantine_bytes: int = 10 * 1024 * 1024,
    ) -> None:
        directory = Path(state_dir)
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / "queue.db"
        self.max_events = max(100, max_events)
        self.max_bytes = max(1024 * 1024, max_bytes)
        self.max_quarantine_events = max(50, max_quarantine_events)
        self.max_quarantine_bytes = max(512 * 1024, max_quarantine_bytes)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS queue ("
            "id TEXT PRIMARY KEY, payload TEXT NOT NULL, created_at INTEGER NOT NULL, "
            "bytes INTEGER NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS quarantine ("
            "id TEXT PRIMARY KEY, payload TEXT NOT NULL, reason TEXT NOT NULL, "
            "created_at INTEGER NOT NULL, bytes INTEGER NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS metrics (key TEXT PRIMARY KEY, value INTEGER NOT NULL)"
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
                self._conn.close()
            except sqlite3.Error:
                pass

    def _increment_metric(self, key: str, amount: int = 1) -> None:
        self._conn.execute(
            "INSERT INTO metrics (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = value + excluded.value",
            (key, amount),
        )

    def _metric(self, key: str) -> int:
        row = self._conn.execute("SELECT value FROM metrics WHERE key = ?", (key,)).fetchone()
        return int(row["value"]) if row else 0

    def _set_metric(self, key: str, value: int) -> None:
        self._conn.execute(
            "INSERT INTO metrics (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def enqueue(self, events: List[Dict[str, Any]]) -> Tuple[int, int, int]:
        """Return (stored, duplicates, dropped_for_bounds)."""
        if not events:
            return 0, 0, 0
        stored = 0
        duplicates = 0
        with self._lock:
            for event in events:
                event_id = str(event.get("event_id") or "")
                if not event_id:
                    continue
                payload = json.dumps(event, separators=(",", ":"))
                try:
                    self._conn.execute(
                        "INSERT INTO queue (id, payload, created_at, bytes) VALUES (?, ?, ?, ?)",
                        (
                            event_id,
                            payload,
                            int(event.get("_queued_at") or time.time() * 1000),
                            len(payload),
                        ),
                    )
                    stored += 1
                except sqlite3.IntegrityError:
                    duplicates += 1
            self._conn.commit()
            dropped = self._enforce_bounds()
            if dropped:
                self._increment_metric("dropped_events", dropped)
            self._conn.commit()
        return max(0, stored - dropped), duplicates, dropped

    def _enforce_bounds(self) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) AS c, COALESCE(SUM(bytes), 0) AS b FROM queue"
        ).fetchone()
        count = int(row["c"] or 0)
        size = int(row["b"] or 0)
        dropped = 0
        while count > self.max_events or size > self.max_bytes:
            victim = self._conn.execute(
                "SELECT id, bytes FROM queue ORDER BY created_at ASC, rowid ASC LIMIT 1"
            ).fetchone()
            if victim is None:
                break
            self._conn.execute("DELETE FROM queue WHERE id = ?", (victim["id"],))
            count -= 1
            size -= int(victim["bytes"] or 0)
            dropped += 1
        if dropped:
            self._conn.execute("PRAGMA incremental_vacuum(100)")
        return dropped

    def peek(self, limit: int) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, payload FROM queue ORDER BY created_at ASC, rowid ASC LIMIT ?",
                (max(1, limit),),
            ).fetchall()
            result = []
            for row in rows:
                try:
                    payload = json.loads(row["payload"])
                    payload.pop("_queued_at", None)
                    payload["event_id"] = row["id"]
                    result.append(payload)
                except (TypeError, ValueError):
                    # Corrupt local payload: quarantine it rather than dropping.
                    self._conn.execute("DELETE FROM queue WHERE id = ?", (row["id"],))
                    self._conn.execute(
                        "INSERT OR IGNORE INTO quarantine "
                        "(id, payload, reason, created_at, bytes) VALUES (?, ?, ?, ?, ?)",
                        (
                            row["id"],
                            row["payload"],
                            "corrupt local queue payload",
                            int(time.time() * 1000),
                            len(row["payload"]),
                        ),
                    )
                    self._increment_metric("rejected_events", 1)
                    self._enforce_quarantine_bounds()
            self._conn.commit()
            return result

    def ack(self, event_ids: Iterable[str]) -> None:
        ids = list(event_ids)
        if not ids:
            return
        with self._lock:
            self._conn.executemany(
                "DELETE FROM queue WHERE id = ?", [(event_id,) for event_id in ids]
            )
            self._conn.commit()

    def quarantine(self, events: List[Dict[str, Any]], reason: str) -> int:
        """Move permanently rejected events into the bounded local quarantine."""
        stored = 0
        now = int(time.time() * 1000)
        with self._lock:
            for event in events:
                event_id = str(event.get("event_id") or f"unknown-{now}-{stored}")
                try:
                    payload = json.dumps(event, separators=(",", ":"))
                except (TypeError, ValueError):
                    payload = json.dumps(
                        {"event_id": event_id, "error": "unserializable event"}, separators=(",", ":")
                    )
                try:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO quarantine "
                        "(id, payload, reason, created_at, bytes) VALUES (?, ?, ?, ?, ?)",
                        (event_id, payload, reason[:500], now, len(payload)),
                    )
                    stored += 1
                except sqlite3.Error:
                    continue
            self._enforce_quarantine_bounds()
            if stored:
                self._increment_metric("rejected_events", stored)
            self._conn.commit()
        return stored

    def _enforce_quarantine_bounds(self) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) AS c, COALESCE(SUM(bytes), 0) AS b FROM quarantine"
        ).fetchone()
        count = int(row["c"] or 0)
        size = int(row["b"] or 0)
        dropped = 0
        while count > self.max_quarantine_events or size > self.max_quarantine_bytes:
            victim = self._conn.execute(
                "SELECT id, bytes FROM quarantine ORDER BY created_at ASC, rowid ASC LIMIT 1"
            ).fetchone()
            if victim is None:
                break
            self._conn.execute("DELETE FROM quarantine WHERE id = ?", (victim["id"],))
            count -= 1
            size -= int(victim["bytes"] or 0)
            dropped += 1
        if dropped:
            self._increment_metric("quarantine_dropped", dropped)
            self._conn.execute("PRAGMA incremental_vacuum(100)")
        return dropped

    def record_delivery_failure(self) -> None:
        with self._lock:
            self._increment_metric("delivery_failures", 1)
            self._conn.commit()

    def record_delivery_success(self) -> None:
        with self._lock:
            self._set_metric("last_delivery_ms", int(time.time() * 1000))
            self._conn.commit()

    def stats(self) -> Dict[str, int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c, COALESCE(SUM(bytes), 0) AS b FROM queue"
            ).fetchone()
            quarantine = self._conn.execute(
                "SELECT COUNT(*) AS c FROM quarantine"
            ).fetchone()
            return {
                "events": int(row["c"] or 0),
                "bytes": int(row["b"] or 0),
                "quarantine_events": int(quarantine["c"] or 0),
                "dropped_total": self._metric("dropped_events"),
                "rejected_total": self._metric("rejected_events"),
                "delivery_failures": self._metric("delivery_failures"),
                "last_delivery_ms": self._metric("last_delivery_ms"),
            }

    def quarantine_items(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, reason, created_at FROM quarantine ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
            return [dict(row) for row in rows]
