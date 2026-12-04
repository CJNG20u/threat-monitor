"""Bounded asynchronous event writer."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .database import Database

logger = logging.getLogger(__name__)


@dataclass
class WriteRequest:
    server_id: str
    events: List[Dict[str, Any]]
    future: asyncio.Future
    accepted: int = 0
    duplicates: int = 0
    accepted_ids: List[str] = field(default_factory=list)
    duplicate_ids: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


class EventWriter:
    def __init__(
        self,
        db: Database,
        max_queue: int = 1000,
        on_written: Optional[Callable[[str, List[Dict[str, Any]]], None]] = None,
    ) -> None:
        self.db = db
        self.queue: asyncio.Queue[WriteRequest] = asyncio.Queue(maxsize=max_queue)
        self._task: Optional[asyncio.Task] = None
        self._on_written = on_written
        self._closing = False
        self.dropped = 0

    async def start(self) -> None:
        self._closing = False
        self._task = asyncio.create_task(self._run(), name="event-writer")

    async def stop(self) -> None:
        self._closing = True
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        # Fail any queued futures so request handlers terminate cleanly.
        while not self.queue.empty():
            request = self.queue.get_nowait()
            if not request.future.done():
                request.future.set_exception(RuntimeError("server is shutting down"))

    async def submit(self, server_id: str, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        if self._closing:
            raise RuntimeError("writer is shutting down")
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        request = WriteRequest(server_id=server_id, events=events, future=future)
        try:
            self.queue.put_nowait(request)
        except asyncio.QueueFull:
            self.dropped += 1
            raise OverflowError("ingestion queue is full")
        return await future

    @property
    def depth(self) -> int:
        return self.queue.qsize()

    async def _run(self) -> None:
        while True:
            try:
                request = await self.queue.get()
            except asyncio.CancelledError:
                raise
            try:
                accepted_ids, duplicate_ids = await self.db.insert_events(request.events)
                request.accepted = len(accepted_ids)
                request.duplicates = len(duplicate_ids)
                request.accepted_ids = accepted_ids
                request.duplicate_ids = duplicate_ids
                if accepted_ids and self._on_written is not None:
                    accepted_set = set(accepted_ids)
                    broadcast_events = [
                        event for event in request.events if str(event.get("id")) in accepted_set
                    ]
                    try:
                        self._on_written(request.server_id, broadcast_events)
                    except Exception:  # noqa: BLE001 - broadcast must not break persistence
                        logger.exception("event broadcast callback failed")
                if not request.future.done():
                    request.future.set_result(
                        {
                            "accepted": request.accepted,
                            "duplicates": request.duplicates,
                            "rejected": 0,
                            "accepted_ids": request.accepted_ids,
                            "duplicate_ids": request.duplicate_ids,
                        }
                    )
            except Exception as exc:  # noqa: BLE001
                logger.exception("event batch write failed")
                if not request.future.done():
                    request.future.set_exception(exc)
            finally:
                self.queue.task_done()
