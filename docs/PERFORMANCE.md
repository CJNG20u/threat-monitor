# Low-resource performance

The runtime is a single Python process serving the PWA, REST API, WebSocket and
two HTTP listeners. SQLite uses WAL mode. There is no Redis, Celery, message
broker or external database.

## Benchmark

`scripts/benchmark.py` creates a temporary SQLite database from the real
migrations, inserts synthetic events in batches and times representative
dashboard queries. It reports peak process RSS and requires only the standard
library.

```bash
python3 scripts/benchmark.py --events 100000 --batch 1000
```

Run it on the same VPS class and disk as production. Compare results before and
after schema, index or retention changes. The numbers are storage/query
indicators, not a guarantee of sustained ingestion capacity.

Example run from this development host (not a VPS guarantee; re-measure on the
target hardware and disk):

```json
{
  "events": 100000,
  "batch_size": 1000,
  "insert_seconds": 0.715,
  "events_per_second": 139925.2,
  "database_bytes": 65243056,
  "peak_rss_kib": 45048,
  "queries": {
    "overview_summary": {"seconds": 0.0167, "rows": 1},
    "top_source_ips": {"seconds": 0.0033, "rows": 20},
    "caddy_status": {"seconds": 0.0082, "rows": 7}
  }
}
```

Record measured results from the owner's target VPS before claiming a capacity
figure in public material.

## Resource controls

- `RETENTION_DAYS` bounds event age. The maintenance loop removes old data in
  bounded batches and stops deleting if no rows remain.
- `DATABASE_MAX_MB` bounds physical database size. Oldest events are removed
  first when the limit is exceeded.
- `RETENTION_BATCH_SIZE` limits work per transaction.
- `VACUUM_MIN_INTERVAL_SECONDS` prevents frequent full-file rewrites.
- `MAX_REQUEST_BYTES`, `MAX_EVENT_BYTES`, `MAX_BATCH_EVENTS` and agent queue
  limits bound memory and ingest bursts.
- `WS_QUEUE_SIZE`, `WS_MAX_CLIENTS` and WebSocket batching bound live fan-out.
- The agent soft-pauses on its own memory/CPU targets and enforces a bounded
  persistent queue and quarantine.

## Sizing guidance

- Start with 1 vCPU / 1 GB for a single low-volume host.
- Use 2 vCPU / 2 GB for several agents, continuous Caddy logs and GeoIP.
- Keep the data volume on local SSD; avoid network filesystems for SQLite.
- Run one application process. In-process rate limiters are per-process; scaling
  across multiple replicas is not supported without a shared limiter design.
- Monitor `/ready`, `/api/system/status`, disk free space and database growth.
