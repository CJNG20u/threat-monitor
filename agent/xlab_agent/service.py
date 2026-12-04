"""Long-running agent service orchestration."""

from __future__ import annotations

import logging
import random
import threading
import time
from typing import Any, Dict, List

from .client import AgentClient, AgentHttpError, AgentNetworkError
from .collectors import build_sources, collect_once
from .config import AgentConfig
from .metrics import SystemMetrics
from .queue import PersistentQueue
from .state import StateStore

logger = logging.getLogger(__name__)


class AgentService:
    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self.state = StateStore(config.state_dir)
        self.queue = PersistentQueue(
            config.state_dir,
            max_events=config.queue_max_events,
            max_bytes=config.queue_max_bytes,
        )
        self.client = AgentClient(config)
        self.metrics = SystemMetrics()
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self._batch_limit = config.batch_size

    def request_stop(self) -> None:
        self._stop.set()

    def run_forever(self) -> None:
        self._threads = [
            threading.Thread(target=self._collector_loop, name="xlab-collector", daemon=True),
            threading.Thread(target=self._sender_loop, name="xlab-sender", daemon=True),
            threading.Thread(target=self._heartbeat_loop, name="xlab-heartbeat", daemon=True),
        ]
        for thread in self._threads:
            thread.start()
        logger.info("agent started (server=%s)", self.config.server_url)
        try:
            while not self._stop.wait(1.0):
                pass
        except KeyboardInterrupt:
            self.request_stop()
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=10)
        self.state.save()
        self.queue.close()
        logger.info("agent stopped")

    def _collector_loop(self) -> None:
        sources = build_sources(self.config)
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                if self.metrics.process_memory_mb() > self.config.resource_limits.max_memory_mb:
                    logger.warning("agent memory soft limit exceeded; pausing collection")
                    self._stop.wait(self.config.poll_interval_seconds * 5)
                    continue
                events = collect_once(self.config, self.state, sources)
                if events:
                    now_ms = int(time.time() * 1000)
                    for event in events:
                        event["_queued_at"] = now_ms
                    stored, duplicates, dropped = self.queue.enqueue(events)
                    self.state.increment("events_collected", len(events))
                    if dropped:
                        logger.warning(
                            "bounded queue dropped %s oldest events (local limit)", dropped
                        )
                    if stored or duplicates:
                        logger.debug(
                            "queued=%s duplicates=%s", stored, duplicates
                        )
                cpu = self.metrics.cpu_percent()
                if cpu > self.config.resource_limits.max_cpu_percent:
                    self._stop.wait(self.config.poll_interval_seconds)
            except Exception:  # noqa: BLE001 - collector must keep running
                logger.exception("collector cycle failed")
            elapsed = time.monotonic() - started
            self._stop.wait(max(0.1, self.config.poll_interval_seconds - elapsed))

    def _sender_loop(self) -> None:
        backoff = 2.0
        while not self._stop.is_set():
            batch = self.queue.peek(self._batch_limit)
            if not batch:
                self._stop.wait(self.config.batch_interval_seconds)
                continue
            ids = [str(event.get("event_id")) for event in batch if event.get("event_id")]
            try:
                result = self.client.post_events(batch)
                self.queue.ack(ids)
                backoff = 2.0
                self._batch_limit = self.config.batch_size
                accepted = int(result.get("accepted", 0) or 0)
                duplicates = int(result.get("duplicates", 0) or 0)
                rejected = int(result.get("rejected", 0) or 0)
                logger.info(
                    "event batch delivered accepted=%s duplicates=%s rejected=%s",
                    accepted,
                    duplicates,
                    rejected,
                )
                self._stop.wait(self.config.batch_interval_seconds)
            except AgentHttpError as exc:
                if exc.status in {401, 403}:
                    logger.error("agent credential rejected by central server; retaining queue")
                    self._sleep_backoff(backoff)
                    backoff = min(300.0, backoff * 2)
                    continue
                if exc.status == 413:
                    self._batch_limit = max(10, self._batch_limit // 2)
                    logger.warning("batch too large; reducing batch size to %s", self._batch_limit)
                    continue
                if exc.status in {400, 422}:
                    # Poison batch: quarantine it so one malformed line cannot
                    # block the queue forever. The server detail is bounded.
                    logger.error("central server rejected batch permanently (%s); dropping", exc)
                    self.queue.ack(ids)
                    self.state.increment("events_rejected", len(ids))
                    continue
                if exc.status == 429:
                    logger.warning("central ingestion rate limit; backing off")
                    self._sleep_backoff(backoff)
                    backoff = min(300.0, backoff * 2)
                    continue
                logger.warning("central server HTTP %s; will retry", exc.status)
                self._sleep_backoff(backoff)
                backoff = min(300.0, backoff * 2)
            except AgentNetworkError as exc:
                logger.warning("central server offline; queue retained (%s)", exc)
                self._sleep_backoff(backoff)
                backoff = min(300.0, backoff * 2)
            except Exception:  # noqa: BLE001
                logger.exception("sender cycle failed")
                self._sleep_backoff(backoff)
                backoff = min(300.0, backoff * 2)

    def _heartbeat_loop(self) -> None:
        backoff = 5.0
        while not self._stop.is_set():
            try:
                stats = self.queue.stats()
                payload = self.metrics.heartbeat_payload(
                    configured_backend=self.config.collectors.firewall_engine,
                    queue_depth=stats["events"],
                )
                self.client.heartbeat(payload)
                backoff = 5.0
                self._stop.wait(self.config.heartbeat_interval_seconds)
            except (AgentHttpError, AgentNetworkError) as exc:
                logger.warning("heartbeat failed: %s", exc)
                self._sleep_backoff(backoff)
                backoff = min(120.0, backoff * 2)
            except Exception:  # noqa: BLE001
                logger.exception("heartbeat cycle failed")
                self._sleep_backoff(backoff)
                backoff = min(120.0, backoff * 2)

    def _sleep_backoff(self, seconds: float) -> None:
        jitter = random.uniform(0, min(2.0, seconds * 0.2))
        self._stop.wait(seconds + jitter)

    def queue_status(self) -> Dict[str, Any]:
        return self.queue.stats()
