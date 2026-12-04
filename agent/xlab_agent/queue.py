"""Bounded persistent SQLite queue used while the central server is offline."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple


class PersistentQueue:
    def __init__(
        self,
        state_dir: str,
        max_events: int = 10000,
        max_bytes: int = 50 * 1024 * 1024,
    ) -> None:
        directory = Path(state_dir)
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / "queue.db"
        self.max_events = max(100, max_events)
        self.max_bytes = max(1024 * 1024, max_bytes)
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
        self._conn.commit()
        self.dropped_total = 0

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
                self._conn.close()
            except sqlite3.Error:
                pass

    def enqueue(self, events: List[Dict[str, Any]]) -> Tuple[int, int, int]:
        """Return (stored, duplicates, dropped_for_bounds)."""
        if not events:
            return 0, 0, 0
        stored = 0
        duplicates = 0
        dropped = 0
        with self._lock:
            for event in events:
                event_id = str(event.get("event_id") or "")
                if not event_id:
                    continue
                payload = json.dumps(event, separators=(",", ":"))
                try:
                    self._conn.execute(
                        "INSERT INTO queue (id, payload, created_at, bytes) VALUES (?, ?, ?, ?)",
                        (event_id, payload, int(event.get("_queued_at") or time.time() * 1000), len(payload)),
                    )
                    stored += 1
                except sqlite3.IntegrityError:
                    duplicates += 1
            self._conn.commit()
            dropped = self._enforce_bounds()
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
            self._conn.commit()
            self.dropped_total += dropped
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
                except ValueError:
                    self._conn.execute("DELETE FROM queue WHERE id = ?", (row["id"],))
            self._conn.commit()
            return result

    def ack(self, event_ids: List[str]) -> None:
        if not event_ids:
            return
        with self._lock:
            self._conn.executemany(
                "DELETE FROM queue WHERE id = ?", [(event_id,) for event_id in event_ids]
            )
            self._conn.commit()

    def stats(self) -> Dict[str, int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c, COALESCE(SUM(bytes), 0) AS b FROM queue"
            ).fetchone()
            return {
                "events": int(row["c"] or 0),
                "bytes": int(row["b"] or 0),
                "dropped_total": self.dropped_total,
            }
