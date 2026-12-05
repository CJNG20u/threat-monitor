# VPS agent

The agent is a read-only Python service. It does not use Docker, does not listen
on a port and only initiates outbound HTTPS connections to the central backend.

## Installation

```bash
git clone https://github.com/CJNG20u/threat-monitor.git
cd threat-monitor
XLAB_ENROLLMENT_TOKEN='xlab_enroll_...' sudo -E ./agent/install.sh \
  --server https://monitor.example.com \
  --enable-caddy --enable-firewall --enable-ssh
```

Without `XLAB_ENROLLMENT_TOKEN`, the service is installed but not started.
Enroll manually:

```bash
sudo -u xlab-agent env PYTHONPATH=/opt/xlab-agent \
  XLAB_ENROLLMENT_TOKEN='xlab_enroll_...' \
  /opt/xlab-agent/venv/bin/python -m xlab_agent enroll \
  --config /etc/xlab-agent/config.yaml
sudo systemctl start xlab-agent
```

## Files

| Path | Purpose |
| --- | --- |
| `/etc/xlab-agent/config.yaml` | Configuration (root:xlab-agent 0640) |
| `/etc/xlab-agent/agent.token` | Agent bearer credential (0600) |
| `/var/lib/xlab-agent/state.json` | File inodes/offsets, journald cursors |
| `/var/lib/xlab-agent/queue.db` | Persistent bounded offline queue |
| `/opt/xlab-agent` | Python package and virtual environment (`PYTHONPATH`) |
| `/etc/systemd/system/xlab-agent.service` | Hardened systemd unit |

## Collectors

Configure any combination of:

- `caddy_access_files` — Caddy JSON access logs.
- `caddy_runtime_files` — Caddy JSON runtime logs.
- `journald.caddy_units` — Caddy service journal (default `caddy.service`).

Caddy runtime messages are parsed through a fixed allowlist. Only recognized
TLS/client-certificate/geographic/reverse-proxy categories produce events; the
raw journal message and arbitrary JSON fields are discarded. Certificate
subjects, serial numbers, JWTs, query parameters, cookies and authorization
headers are never written to the local queue. Runtime collection is optional and
configured by the runtime files/units above.
- `firewall_files` — UFW/iptables/nftables kernel/syslog files.
- `journald.firewall_units` — e.g. `["kernel"]` for kernel firewall logs.
- `ssh_auth_files` — `/var/log/auth.log`.
- `journald.ssh_units` — `ssh.service`, `sshd.service`.
- `fail2ban_log` / `journald.fail2ban_units` — optional Fail2Ban history.

The agent tails each file from its persisted inode/offset. On rotation it reads
the new file from the beginning. A trailing partial line is buffered until the
next write. Journald uses `--after-cursor` and persists the cursor per
unit/format; an expired cursor falls back to the bounded lookback window.

Checkpoints are advanced in memory while parsing but persisted only **after**
events are committed to the durable local queue. A crash between queue commit and
state save causes replay, which the backend deduplicates. A crash before queue
commit does not lose the checkpoint. On first start, `read_from_beginning: false`
starts at the current file end; `true` imports at most `initial_lookback_bytes`
from the end, never the entire historical file by default.

## Offline behavior

Events are written to a SQLite queue before transmission. If the central server
is unavailable:

- Collection continues.
- Sender retries with exponential backoff and jitter (capped at 300 s).
- The queue is bounded by `queue_max_events` and `queue_max_bytes`.
- When a bound is exceeded, the oldest queued events are dropped and a counter
  is logged/exposed in local status.
- Heartbeats retry separately.

The queue survives service restarts and reboots. Once connectivity returns,
queued batches are sent in order. Backend deduplication makes retries safe.

## Reliability

- Batches are configurable (`batch_size`, default 100).
- The backend validates each event independently and returns per-event results.
- Accepted, duplicate and explicitly rejected events are acknowledged; malformed
  events go to a bounded local SQLite quarantine with a reason.
- A 413 response halves the batch limit; at minimum batch size the offending
  event is quarantined instead of retrying forever.
- Temporary 400/422 responses quarantine the batch rather than silently dropping
  telemetry. 401/403 retains the queue and backs off.
- `Retry-After` is respected and backoff uses jitter.
- Heartbeats report queue depth, dropped events, rejected/quarantined events,
  delivery failures, last successful delivery and collector health.
- Graceful SIGTERM/SIGINT saves state and closes the queue.

## Resource limits

`resource_limits.max_cpu_percent` is a soft target: above it the collector sleeps
an extra poll interval. `max_memory_mb` pauses collection if the agent's own RSS
exceeds it. The systemd unit additionally applies `MemoryMax=192M`,
`CPUQuota=15%` and `TasksMax=32`.

Measured during verification on a small Debian host with a 1 s test polling
interval: roughly 30 MB RSS and about 1% CPU with no queued backlog (the default
2 s polling interval is lower). Actual values depend on log volume and Python
version. This is an engineering target, not a guarantee.

## Permissions

The installer creates `xlab-agent` as a system account with no shell. It adds
the account to `systemd-journal` and `adm` when present. For Caddy files:

```bash
sudo usermod -aG caddy xlab-agent
sudo systemctl restart xlab-agent
# or a narrow ACL:
sudo setfacl -m u:xlab-agent:r /var/log/caddy/access.json
```

The agent never writes to monitored service logs or configuration. It only reads
logs and writes its own state directory.

## Configuration reference

See [`agent/config.example.yaml`](../agent/config.example.yaml). Important
options:

| Key | Meaning |
| --- | --- |
| `server_url` | Central dashboard origin (HTTPS unless explicitly allowed for private hosts) |
| `token_file` | Agent credential path |
| `state_dir` | Persistent state/queue directory |
| `poll_interval_seconds` | Log polling interval |
| `batch_size` | Events per ingestion request (1–500) |
| `batch_interval_seconds` | Delay between sender cycles |
| `heartbeat_interval_seconds` | Heartbeat interval (≥10) |
| `queue_max_events` / `queue_max_bytes` | Bounded offline queue |
| `max_quarantine_events` / `max_quarantine_bytes` | Bounded permanent-rejection quarantine |
| `collectors.caddy_mtls_success_monitoring` | Explicit opt-in after Caddy boolean success marker is configured |
| `collectors.caddy_mtls_rejection_monitoring` | Explicit opt-in after Caddy runtime certificate evidence is configured |
| `max_event_bytes` | Local per-event size limit |
| `initial_lookback_bytes` | Bounded historical import on first start |
| `max_events_per_cycle` | Collection burst cap |
| `read_from_beginning` | For first start only: read existing file content |
| `tls_ca_file` | Private CA for WireGuard-internal HTTPS |
| `tls_client_cert_file` / `tls_client_key_file` | Optional client certificate when Caddy requires mTLS for agent ingestion |
| `allow_insecure_http` | Only loopback/private hosts; TLS verification is never disabled |
| `trusted_proxies` | Only honor `X-Forwarded-For` from these networks |

## Commands

```bash
xlab-agent check-config --config /etc/xlab-agent/config.yaml
xlab-agent run --config /etc/xlab-agent/config.yaml
xlab-agent status --config /etc/xlab-agent/config.yaml
XLAB_ENROLLMENT_TOKEN='xlab_enroll_...' xlab-agent enroll --server https://... --config ...
```

`status` prints only local queue counters and whether a credential exists; it
never prints the credential.

## Uninstallation

```bash
sudo ./agent/uninstall.sh           # removes binaries/service, keeps data
sudo ./agent/uninstall.sh --purge   # removes configuration/queue/account
```

Caddy, firewall and SSH configuration are never touched.
