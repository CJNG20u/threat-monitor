"""Long-running agent service orchestration."""

from __future__ import annotations

import json
import logging
import random
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

from .client import AgentClient, AgentHttpError, AgentNetworkError
from .collectors import build_sources, collect_once, collector_health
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
            max_quarantine_events=config.max_quarantine_events,
            max_quarantine_bytes=config.max_quarantine_bytes,
        )
        self.client = AgentClient(config)
        self.metrics = SystemMetrics()
        self.sources = build_sources(config)
        self._last_collector_event: Dict[str, float] = {}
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
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                if self.metrics.process_memory_mb() > self.config.resource_limits.max_memory_mb:
                    logger.warning("agent memory soft limit exceeded; pausing collection")
                    self._stop.wait(self.config.poll_interval_seconds * 5)
                    continue
                snapshot = self.state.snapshot()
                events = collect_once(self.config, self.state, self.sources)
                oversized = []
                normal = []
                for event in events:
                    collector_name = event.pop("_collector", None)
                    if collector_name:
                        self._last_collector_event[collector_name] = time.time()
                    try:
                        encoded = json.dumps(event, separators=(",", ":")).encode("utf-8")
                    except (TypeError, ValueError):
                        oversized.append((event, "event is not JSON-serializable"))
                        continue
                    if len(encoded) > self.config.max_event_bytes:
                        oversized.append(
                            (event, f"event exceeds local max_event_bytes ({self.config.max_event_bytes})")
                        )
                    else:
                        normal.append(event)
                if oversized:
                    self.queue.quarantine([item[0] for item in oversized], "oversized local event")
                    self.state.increment("events_rejected", len(oversized))
                if normal:
                    now_ms = int(time.time() * 1000)
                    for event in normal:
                        event["_queued_at"] = now_ms
                    try:
                        stored, duplicates, dropped = self.queue.enqueue(normal)
                    except Exception:
                        # Never advance file/journald checkpoints when the durable
                        # queue commit did not succeed.
                        self.state.restore(snapshot)
                        raise
                    self.state.increment("events_collected", len(normal))
                    if dropped:
                        logger.warning(
                            "bounded queue dropped %s oldest events (local limit)", dropped
                        )
                    if stored or duplicates:
                        logger.debug("queued=%s duplicates=%s", stored, duplicates)
                # Checkpoints become durable only after successful queue commit.
                self.state.save()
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
                results = result.get("results")
                if not isinstance(results, list):
                    logger.error("central server omitted per-event results; retaining batch")
                    self.queue.record_delivery_failure()
                    self._sleep_backoff(backoff)
                    backoff = min(300.0, backoff * 2)
                    continue
                by_id = {str(event.get("event_id")): event for event in batch}
                ack_ids: List[str] = []
                rejected: List[Dict[str, Any]] = []
                for item in results:
                    if not isinstance(item, dict):
                        continue
                    event_id = str(item.get("event_id") or "")
                    status = item.get("status")
                    if status in {"accepted", "duplicate"}:
                        if event_id in by_id:
                            ack_ids.append(event_id)
                    elif status == "rejected":
                        if event_id in by_id:
                            rejected.append(by_id[event_id])
                            ack_ids.append(event_id)
                if rejected:
                    self.queue.quarantine(rejected, "central server rejected event")
                if ack_ids:
                    self.queue.ack(ack_ids)
                self.queue.record_delivery_success()
                backoff = 2.0
                self._batch_limit = self.config.batch_size
                accepted = int(result.get("accepted", 0) or 0)
                duplicates = int(result.get("duplicates", 0) or 0)
                rejected_count = int(result.get("rejected", 0) or 0)
                logger.info(
                    "event batch delivered accepted=%s duplicates=%s rejected=%s acknowledged=%s",
                    accepted,
                    duplicates,
                    rejected_count,
                    len(ack_ids),
                )
                self._stop.wait(self.config.batch_interval_seconds)
            except AgentHttpError as exc:
                self.queue.record_delivery_failure()
                if exc.status in {401, 403}:
                    logger.error("agent credential rejected; retaining queue")
                    self._sleep_backoff(max(backoff, exc.retry_after))
                    backoff = min(300.0, backoff * 2)
                    continue
                if exc.status == 413:
                    if self._batch_limit > 1:
                        self._batch_limit = max(1, self._batch_limit // 2)
                        logger.warning(
                            "batch too large; reducing batch size to %s", self._batch_limit
                        )
                    else:
                        # Never retry one permanently oversized event forever.
                        self.queue.quarantine(batch, "central server rejected oversized event (HTTP 413)")
                        self.queue.ack(ids)
                        logger.error("single event exceeded central request limit; quarantined")
                        self._batch_limit = self.config.batch_size
                    continue
                if exc.status in {400, 422}:
                    self.queue.quarantine(batch, f"central server rejected batch (HTTP {exc.status})")
                    self.queue.ack(ids)
                    logger.error("central server rejected batch permanently; quarantined")
                    continue
                if exc.status == 429:
                    logger.warning("central ingestion rate limit; backing off")
                    self._sleep_backoff(max(backoff, exc.retry_after))
                    backoff = min(300.0, backoff * 2)
                    continue
                logger.warning("central server HTTP %s; will retry", exc.status)
                self._sleep_backoff(max(backoff, exc.retry_after))
                backoff = min(300.0, backoff * 2)
            except AgentNetworkError as exc:
                self.queue.record_delivery_failure()
                logger.warning("central server offline; queue retained (%s)", exc)
                self._sleep_backoff(backoff)
                backoff = min(300.0, backoff * 2)
            except Exception:  # noqa: BLE001
                self.queue.record_delivery_failure()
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
                last_delivery = stats.get("last_delivery_ms") or 0
                payload.update(
                    {
                        "dropped_events": stats["dropped_total"],
                        "rejected_events": stats["rejected_total"],
                        "delivery_failures": stats["delivery_failures"],
                        "last_delivery_at": (
                            datetime.fromtimestamp(last_delivery / 1000, tz=timezone.utc)
                            .isoformat()
                            .replace("+00:00", "Z")
                            if last_delivery
                            else None
                        ),
                        "collectors": collector_health(
                            self.config, self.sources, self._last_collector_event
                        ),
                    }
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
