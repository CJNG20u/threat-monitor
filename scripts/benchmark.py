#!/usr/bin/env python3
"""Reproducible lightweight storage benchmark for low-resource VPS checks.

This script intentionally uses only the Python standard library and a temporary
SQLite database. It measures bulk event insertion and representative dashboard
queries, then reports the process peak RSS. Run it on the same class of VPS and
disk you intend to deploy on; numbers are indicative, not a capacity promise.
"""

from __future__ import annotations

import argparse
import json
import random
import resource
import sqlite3
import tempfile
import time
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parent.parent / "backend" / "migrations"
SOURCES = ["Caddy", "Linux firewall", "SSH", "Fail2Ban", "mTLS"]
CLASSIFICATIONS = [
    "Allowed connection",
    "Suspicious HTTP request",
    "HTTP request denied",
    "SSH authentication failure",
    "Firewall blocked connection",
    "mTLS authentication success",
    "mTLS missing client certificate",
]


def build_database(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=NORMAL")
    for migration in sorted(MIGRATIONS.glob("*.sql")):
        connection.executescript(migration.read_text(encoding="utf-8"))
    now = int(time.time() * 1000)
    connection.execute(
        "INSERT OR IGNORE INTO servers "
        "(id, name, hostname, created_at_ms, updated_at_ms) "
        "VALUES ('bench-server', 'benchmark', 'benchmark', ?, ?)",
        (now, now),
    )
    connection.commit()
    return connection


def seed(connection: sqlite3.Connection, events: int, batch: int) -> float:
    started = time.perf_counter()
    now_ms = int(time.time() * 1000)
    sql = (
        "INSERT INTO events (id, server_id, ts_ms, source, classification, action, source_ip, "
        "destination_port, protocol, raw_log_summary, country_code, iso_numeric, created_at_ms) "
        "VALUES (?, 'bench-server', ?, ?, ?, ?, ?, 443, 'HTTPS', 'benchmark', 'DE', '276', ?)"
    )
    rows = []
    for index in range(events):
        source = SOURCES[index % len(SOURCES)]
        classification = CLASSIFICATIONS[index % len(CLASSIFICATIONS)]
        action = "blocked" if "denied" in classification or "failure" in classification else "allowed"
        rows.append(
            (
                f"bench-{index}",
                now_ms - (events - index) * 1000,
                source,
                classification,
                action,
                f"203.0.113.{index % 250 + 1}",
                now_ms,
            )
        )
        if len(rows) >= batch:
            connection.executemany(sql, rows)
            connection.commit()
            rows.clear()
    if rows:
        connection.executemany(sql, rows)
        connection.commit()
    return time.perf_counter() - started


def timed(connection: sqlite3.Connection, sql: str, params=()) -> tuple[float, int]:
    started = time.perf_counter()
    result = connection.execute(sql, params).fetchall()
    return time.perf_counter() - started, len(result)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=100_000)
    parser.add_argument("--batch", type=int, default=1000)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="xlab-benchmark-") as directory:
        db_path = Path(directory) / "benchmark.db"
        connection = build_database(db_path)
        insert_seconds = seed(connection, max(1, args.events), max(1, args.batch))
        queries = {
            "overview_summary": (
                "SELECT COUNT(*), SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) FROM events "
                "WHERE ts_ms >= ?",
                (int(time.time() * 1000) - 86_400_000,),
            ),
            "top_source_ips": (
                "SELECT source_ip, COUNT(*) c FROM events GROUP BY source_ip "
                "ORDER BY c DESC LIMIT 20",
                (),
            ),
            "caddy_status": (
                "SELECT classification, COUNT(*) c FROM events WHERE source='Caddy' "
                "GROUP BY classification ORDER BY c DESC",
                (),
            ),
        }
        query_results = {}
        for name, (sql, params) in queries.items():
            seconds, rows = timed(connection, sql, params)
            query_results[name] = {"seconds": round(seconds, 4), "rows": rows}
        db_bytes = sum(
            path.stat().st_size
            for path in (db_path, Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm"))
            if path.exists()
        )
        connection.close()

    peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    output = {
        "events": args.events,
        "batch_size": args.batch,
        "insert_seconds": round(insert_seconds, 3),
        "events_per_second": round(args.events / insert_seconds, 1) if insert_seconds else 0,
        "database_bytes": db_bytes,
        "queries": query_results,
        "peak_rss_kib": peak_rss,
    }
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
