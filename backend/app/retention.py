"""Time- and size-based retention with bounded maintenance work."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Optional

from .config import Settings
from .database import Database

logger = logging.getLogger(__name__)


class RetentionManager:
    def __init__(self, db: Database, settings: Settings, writer=None) -> None:
        self.db = db
        self.settings = settings
        self.writer = writer
        self._task: Optional[asyncio.Task] = None

    async def start(self) -> None:
        # Run once shortly after startup, then on the configured interval.
        self._task = asyncio.create_task(self._loop(), name="retention")

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        await asyncio.sleep(10)
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                logger.exception("retention run failed")
            await asyncio.sleep(max(300, self.settings.retention_interval_seconds))

    async def run_once(self) -> dict:
        # Do not compete with active ingestion.
        if self.writer is not None:
            waited = 0
            while getattr(self.writer, "depth", 0) > 50 and waited < 300:
                await asyncio.sleep(1)
                waited += 1
        stored_days = await self.db.get_setting("retention_days", self.settings.retention_days)
        try:
            retention_days = max(1, int(stored_days))
        except (TypeError, ValueError):
            retention_days = self.settings.retention_days
        cutoff_ms = int((time.time() - retention_days * 86400) * 1000)
        deleted = 0
        for _ in range(1000):
            count = await self.db.execute(
                "DELETE FROM events WHERE rowid IN "
                "(SELECT rowid FROM events WHERE ts_ms < ? LIMIT ?)",
                (cutoff_ms, self.settings.retention_batch_size),
            )
            deleted += max(0, count)
            if count < self.settings.retention_batch_size:
                break
        size_deleted = 0
        max_bytes = self.settings.database_max_mb * 1024 * 1024
        while await self.db.database_size_bytes() > max_bytes:
            count = await self.db.execute(
                "DELETE FROM events WHERE rowid IN "
                "(SELECT rowid FROM events ORDER BY ts_ms ASC LIMIT ?)",
                (self.settings.retention_batch_size,),
            )
            size_deleted += max(0, count)
            if count <= 0:
                break
        over_limit = await self.db.database_size_bytes() > max_bytes
        vacuumed = False
        if self.settings.vacuum_enabled and (over_limit or (deleted + size_deleted) > 0):
            last_vacuum = int(await self.db.get_setting("last_vacuum_ms", 0) or 0)
            if (time.time() * 1000) - last_vacuum >= self.settings.vacuum_min_interval_seconds * 1000:
                # VACUUM is deliberately rare and only runs when the writer
                # queue is quiet. Retention deletes alone do not shrink SQLite.
                try:
                    await self.db.reclaim_space()
                    await self.db.set_setting("last_vacuum_ms", int(time.time() * 1000))
                    vacuumed = True
                except Exception:  # noqa: BLE001 - maintenance must not fail retention
                    logger.warning(
                        "database VACUUM deferred because the database is busy",
                        exc_info=True,
                    )
        else:
            await self.db.checkpoint()
        finished = int(time.time() * 1000)
        await self.db.set_setting("last_cleanup_ms", finished)
        await self.db.set_setting(
            "last_cleanup_result",
            {"age_deleted": deleted, "size_deleted": size_deleted, "vacuumed": vacuumed},
        )
        if deleted or size_deleted:
            logger.info(
                "retention removed events (age=%s size=%s vacuumed=%s)",
                deleted,
                size_deleted,
                vacuumed,
            )
        return {
            "age_deleted": deleted,
            "size_deleted": size_deleted,
            "vacuumed": vacuumed,
            "finished_ms": finished,
        }
