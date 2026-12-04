"""Authenticated, bounded WebSocket fan-out."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from fastapi import WebSocket

from .config import Settings
from .serializers import event_to_api

logger = logging.getLogger(__name__)


@dataclass(eq=False)
class WsClient:
    websocket: WebSocket
    server_id: str
    queue: asyncio.Queue = field(default_factory=asyncio.Queue)
    task: Optional[asyncio.Task] = None
    dropped: int = 0


class RealtimeHub:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.clients: set[WsClient] = set()
        self.servers: Dict[str, Dict[str, Any]] = {}
        self.dropped_total = 0

    def set_server(self, server_row: Any) -> None:
        data = dict(server_row)
        self.servers[data["id"]] = data

    def remove_server(self, server_id: str) -> None:
        self.servers.pop(server_id, None)

    async def register(self, websocket: WebSocket, server_id: str) -> WsClient:
        await websocket.accept()
        client = WsClient(
            websocket=websocket,
            server_id=server_id,
            queue=asyncio.Queue(maxsize=self.settings.ws_queue_size),
        )
        client.task = asyncio.create_task(self._sender(client), name="ws-sender")
        self.clients.add(client)
        return client

    async def unregister(self, client: WsClient) -> None:
        self.clients.discard(client)
        if client.task:
            client.task.cancel()
            try:
                await client.task
            except asyncio.CancelledError:
                pass
            client.task = None
        try:
            await client.websocket.close()
        except Exception:  # noqa: BLE001
            pass

    def publish_rows(self, server_id: str, rows: List[Dict[str, Any]]) -> None:
        """Called by the bounded writer callback; never blocks ingestion."""
        server = self.servers.get(server_id, {"id": server_id, "name": server_id})
        if not self.clients:
            return
        for row in rows:
            payload = event_to_api(row, server)
            for client in list(self.clients):
                if client.server_id not in ("all", "", server_id):
                    continue
                try:
                    client.queue.put_nowait(payload)
                except asyncio.QueueFull:
                    # Drop the oldest buffered event for this slow consumer.
                    try:
                        client.queue.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                    try:
                        client.queue.put_nowait(payload)
                    except asyncio.QueueFull:
                        client.dropped += 1
                        self.dropped_total += 1

    async def _sender(self, client: WsClient) -> None:
        try:
            while True:
                try:
                    first = await asyncio.wait_for(client.queue.get(), timeout=25.0)
                except asyncio.TimeoutError:
                    await client.websocket.send_json(
                        {"type": "heartbeat", "ts": asyncio.get_running_loop().time()}
                    )
                    continue
                batch = [first]
                # Short coalescing window keeps the map responsive without one
                # frame per event under heavy traffic.
                await asyncio.sleep(0.15)
                while len(batch) < self.settings.ws_batch_max_events:
                    try:
                        batch.append(client.queue.get_nowait())
                    except asyncio.QueueEmpty:
                        break
                await client.websocket.send_json(batch)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - client disconnected
            pass

    async def close_all(self) -> None:
        for client in list(self.clients):
            await self.unregister(client)
