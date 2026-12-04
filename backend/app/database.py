"""Async SQLite access layer with WAL, migrations and a serialized writer."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Dict, Iterable, List, Optional, Sequence

import aiosqlite

logger = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"


def now_ms() -> int:
    return int(time.time() * 1000)


class Database:
    def __init__(self, path: Path, migration_dir: Path = MIGRATIONS_DIR) -> None:
        self.path = Path(path)
        self.migration_dir = Path(migration_dir)
        self._writer: Optional[aiosqlite.Connection] = None
        self._write_lock = asyncio.Lock()
        self._closed = False

    async def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._writer = await aiosqlite.connect(self.path, isolation_level=None)
        self._writer.row_factory = aiosqlite.Row
        await self._apply_pragmas(self._writer)
        await self._run_migrations()

    async def _apply_pragmas(self, conn: aiosqlite.Connection) -> None:
        for pragma in (
            "PRAGMA journal_mode=WAL",
            "PRAGMA synchronous=NORMAL",
            "PRAGMA busy_timeout=5000",
            "PRAGMA foreign_keys=ON",
            "PRAGMA temp_store=MEMORY",
            "PRAGMA cache_size=-16000",
            "PRAGMA mmap_size=134217728",
        ):
            cursor = await conn.execute(pragma)
            try:
                await cursor.fetchall()
            finally:
                await cursor.close()

    async def _run_migrations(self) -> None:
        assert self._writer is not None
        await self._writer.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations "
            "(version TEXT PRIMARY KEY, applied_at_ms INTEGER NOT NULL)"
        )
        cursor = await self._writer.execute("SELECT version FROM schema_migrations")
        try:
            applied = {row[0] for row in await cursor.fetchall()}
        finally:
            await cursor.close()
        for migration in sorted(self.migration_dir.glob("*.sql")):
            version = migration.stem
            if version in applied:
                continue
            sql = migration.read_text(encoding="utf-8")
            logger.info("Applying database migration %s", version)
            await self._writer.executescript(sql)
            await self._writer.execute(
                "INSERT OR REPLACE INTO schema_migrations (version, applied_at_ms) VALUES (?, ?)",
                (version, now_ms()),
            )

    @asynccontextmanager
    async def reader(self) -> AsyncIterator[aiosqlite.Connection]:
        conn = await aiosqlite.connect(self.path, isolation_level=None)
        conn.row_factory = aiosqlite.Row
        try:
            await conn.execute("PRAGMA query_only=ON")
            await conn.execute("PRAGMA busy_timeout=5000")
            await conn.execute("PRAGMA foreign_keys=ON")
            yield conn
        finally:
            await conn.close()

    async def fetchall(
        self, sql: str, params: Sequence[Any] = ()
    ) -> List[aiosqlite.Row]:
        async with self.reader() as conn:
            cursor = await conn.execute(sql, params)
            return list(await cursor.fetchall())

    async def fetchone(
        self, sql: str, params: Sequence[Any] = ()
    ) -> Optional[aiosqlite.Row]:
        async with self.reader() as conn:
            cursor = await conn.execute(sql, params)
            return await cursor.fetchone()

    async def scalar(self, sql: str, params: Sequence[Any] = (), default: Any = 0) -> Any:
        row = await self.fetchone(sql, params)
        if row is None or row[0] is None:
            return default
        return row[0]

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        async with self._write_lock:
            assert self._writer is not None
            cursor = await self._writer.execute(sql, params)
            try:
                await self._writer.commit()
                return cursor.rowcount
            finally:
                await cursor.close()

    async def executemany(self, sql: str, rows: Iterable[Sequence[Any]]) -> int:
        async with self._write_lock:
            assert self._writer is not None
            before = self._writer.total_changes
            cursor = await self._writer.executemany(sql, list(rows))
            try:
                await self._writer.commit()
                return self._writer.total_changes - before
            finally:
                await cursor.close()

    async def insert_events(
        self, events: List[Dict[str, Any]]
    ) -> tuple[List[str], List[str]]:
        """Insert a batch atomically and return (accepted_ids, duplicate_ids)."""
        if not events:
            return [], []
        columns = [
            "id", "server_id", "ts_ms", "source", "classification", "action",
            "source_ip", "source_port", "destination_ip", "destination_port",
            "protocol", "domain", "http_method", "http_path", "http_status",
            "response_time_ms", "response_size", "username", "auth_method",
            "firewall_engine", "network_interface", "rule_id", "user_agent", "tls_version",
            "tls_cipher", "auth_outcome", "policy_reason", "log_evidence",
            "raw_log_summary", "country_code", "iso_numeric", "country_name",
            "city", "latitude", "longitude", "asn", "isp", "organization",
            "created_at_ms",
        ]
        placeholders = ", ".join("?" for _ in columns)
        sql = (
            f"INSERT OR IGNORE INTO events ({', '.join(columns)}) "
            f"VALUES ({placeholders})"
        )
        rows = [[event.get(col) for col in columns] for event in events]
        ids = [str(event["id"]) for event in events]
        async with self._write_lock:
            assert self._writer is not None
            existing: set[str] = set()
            # SQLite's default parameter limit is high enough for a 500-event
            # batch; chunk defensively for larger configured limits.
            for start in range(0, len(ids), 400):
                chunk = ids[start : start + 400]
                marks = ", ".join("?" for _ in chunk)
                cursor = await self._writer.execute(
                    f"SELECT id FROM events WHERE id IN ({marks})", chunk
                )
                existing.update(row[0] for row in await cursor.fetchall())
                await cursor.close()
            new_rows = [row for row, event_id in zip(rows, ids) if event_id not in existing]
            new_ids = [event_id for event_id in ids if event_id not in existing]
            duplicate_ids = [event_id for event_id in ids if event_id in existing]
            if new_rows:
                cursor = await self._writer.executemany(sql, new_rows)
                try:
                    await self._writer.commit()
                finally:
                    await cursor.close()
        return new_ids, duplicate_ids

    async def consume_enrollment_token(
        self, token_hash: str, credential: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Atomically consume a one-time enrollment token and create an agent token."""
        async with self._write_lock:
            assert self._writer is not None
            cursor = await self._writer.execute(
                "SELECT * FROM agent_credentials WHERE token_hash = ? AND kind = 'enrollment'",
                (token_hash,),
            )
            row = await cursor.fetchone()
            if row is None or row["revoked_at_ms"] is not None:
                return None
            if row["expires_at_ms"] is not None and row["expires_at_ms"] < now_ms():
                return None
            server_cursor = await self._writer.execute(
                "SELECT * FROM servers WHERE id = ?", (row["server_id"],)
            )
            server = await server_cursor.fetchone()
            if server is None:
                return None
            await self._writer.execute(
                "UPDATE agent_credentials SET revoked_at_ms = ? WHERE id = ?",
                (now_ms(), row["id"]),
            )
            await self._writer.execute(
                "INSERT INTO agent_credentials "
                "(id, server_id, kind, token_prefix, token_hash, label, created_at_ms) "
                "VALUES (?, ?, 'agent', ?, ?, ?, ?)",
                (
                    credential["id"],
                    row["server_id"],
                    credential["token_prefix"],
                    credential["token_hash"],
                    credential.get("label", "agent"),
                    now_ms(),
                ),
            )
            await self._writer.commit()
            return dict(server)

    async def create_enrollment(
        self, server_id: str, credential: Dict[str, Any]
    ) -> bool:
        async with self._write_lock:
            assert self._writer is not None
            cursor = await self._writer.execute(
                "SELECT id FROM servers WHERE id = ?", (server_id,)
            )
            if await cursor.fetchone() is None:
                return False
            await self._writer.execute(
                "INSERT INTO agent_credentials "
                "(id, server_id, kind, token_prefix, token_hash, label, created_at_ms, expires_at_ms) "
                "VALUES (?, ?, 'enrollment', ?, ?, ?, ?, ?)",
                (
                    credential["id"],
                    server_id,
                    credential["token_prefix"],
                    credential["token_hash"],
                    credential.get("label", "enrollment"),
                    now_ms(),
                    credential["expires_at_ms"],
                ),
            )
            await self._writer.commit()
            return True

    async def get_setting(self, key: str, default: Any = None) -> Any:
        row = await self.fetchone("SELECT value FROM settings WHERE key = ?", (key,))
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except (TypeError, ValueError):
            return default

    async def set_setting(self, key: str, value: Any) -> None:
        await self.execute(
            "INSERT INTO settings (key, value, updated_at_ms) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms",
            (key, json.dumps(value, separators=(",", ":")), now_ms()),
        )

    async def database_size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(self.path) + suffix)
            try:
                total += candidate.stat().st_size
            except OSError:
                pass
        return total

    async def checkpoint(self) -> None:
        async with self._write_lock:
            assert self._writer is not None
            cursor = await self._writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            try:
                await cursor.fetchall()
            finally:
                await cursor.close()

    async def reclaim_space(self) -> None:
        """Run a full VACUUM only from the low-ingestion maintenance path."""
        async with self._write_lock:
            assert self._writer is not None
            cursor = await self._writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            try:
                await cursor.fetchall()
            finally:
                await cursor.close()
            cursor = await self._writer.execute("VACUUM")
            try:
                await cursor.fetchall()
            finally:
                await cursor.close()

    async def close(self) -> None:
        self._closed = True
        if self._writer is not None:
            try:
                await self._writer.commit()
                await self._writer.close()
            finally:
                self._writer = None
