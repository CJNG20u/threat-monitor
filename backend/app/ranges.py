"""Time range parsing and bucket helpers (UTC)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from fastapi import HTTPException

PRESETS = {
    "1h": (3600, 12),
    "24h": (86400, 24),
    "7d": (7 * 86400, 14),
    "30d": (30 * 86400, 15),
}


@dataclass(frozen=True)
class TimeWindow:
    start_ms: int
    end_ms: int
    previous_start_ms: int
    previous_end_ms: int
    bucket_ms: int
    bucket_count: int
    start: datetime
    end: datetime
    preset: str


def _parse_bound(value: Optional[str], end_of_day: bool) -> Optional[datetime]:
    if not value:
        return None
    text = value.strip()
    try:
        if len(text) == 10:
            parsed = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if end_of_day:
                parsed = parsed + timedelta(days=1) - timedelta(milliseconds=1)
            return parsed
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid date range bound") from exc


def parse_window(
    preset: Optional[str], start: Optional[str], end: Optional[str]
) -> TimeWindow:
    now = datetime.now(timezone.utc)
    selected = (preset or "24h").lower()
    if selected == "custom":
        start_dt = _parse_bound(start, False)
        end_dt = _parse_bound(end, True)
        if start_dt is None and end_dt is None:
            start_dt = now - timedelta(hours=24)
            end_dt = now
        elif start_dt is None:
            start_dt = (end_dt or now) - timedelta(hours=24)
        elif end_dt is None:
            end_dt = now
        if end_dt is None or start_dt is None or end_dt <= start_dt:
            raise HTTPException(status_code=400, detail="Invalid custom time range")
        duration = end_dt - start_dt
        if duration > timedelta(days=366):
            raise HTTPException(status_code=400, detail="Time range cannot exceed 366 days")
        bucket_count = 24
        # Keep buckets at least one minute wide to avoid pathological queries.
        bucket_ms = max(60_000, int(duration.total_seconds() * 1000 / bucket_count))
        preset_name = "custom"
    elif selected in PRESETS:
        seconds, bucket_count = PRESETS[selected]
        end_dt = now
        start_dt = end_dt - timedelta(seconds=seconds)
        bucket_ms = int(seconds * 1000 / bucket_count)
        preset_name = selected
    else:
        raise HTTPException(status_code=400, detail="range must be 1h, 24h, 7d, 30d or custom")

    duration_ms = int((end_dt - start_dt).total_seconds() * 1000)
    return TimeWindow(
        start_ms=int(start_dt.timestamp() * 1000),
        end_ms=int(end_dt.timestamp() * 1000),
        previous_start_ms=int(start_dt.timestamp() * 1000) - duration_ms,
        previous_end_ms=int(start_dt.timestamp() * 1000),
        bucket_ms=bucket_ms,
        bucket_count=bucket_count,
        start=start_dt,
        end=end_dt,
        preset=preset_name,
    )


def server_filter(server_id: Optional[str]) -> Tuple[str, list]:
    if not server_id or server_id == "all":
        return "", []
    return " AND server_id = ?", [server_id]


def bucket_index(ts_ms: int, window: TimeWindow) -> int:
    if window.bucket_ms <= 0:
        return 0
    return max(0, min(window.bucket_count - 1, (ts_ms - window.start_ms) // window.bucket_ms))


def bucket_labels(window: TimeWindow) -> list:
    labels = []
    for index in range(window.bucket_count):
        ts = window.start + timedelta(
            milliseconds=index * window.bucket_ms
        )
        if window.preset in {"1h", "24h"}:
            labels.append(ts.strftime("%H:%M"))
        else:
            labels.append(ts.strftime("%b %d"))
    return labels


def bucket_timestamps(window: TimeWindow) -> list:
    return [
        window.start + timedelta(milliseconds=index * window.bucket_ms)
        for index in range(window.bucket_count)
    ]
