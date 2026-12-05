from __future__ import annotations

import os
from pathlib import Path

from xlab_agent.collectors import FileTail, build_sources, collect_once, collector_health
from xlab_agent.config import AgentConfig, CollectorsConfig
from xlab_agent.parsers.caddy import parse_access_line
from xlab_agent.queue import PersistentQueue
from xlab_agent.state import StateStore


def event(event_id: str):
    return {"event_id": event_id, "timestamp": "2026-12-04T12:00:00Z", "source": "SSH"}


def test_persistent_queue_dedupes_and_bounds(tmp_path):
    queue = PersistentQueue(str(tmp_path), max_events=100, max_bytes=2 * 1024 * 1024)
    try:
        stored, duplicates, dropped = queue.enqueue([event(f"e{i}") for i in range(105)])
        assert stored == 100
        assert dropped == 5
        stats = queue.stats()
        assert stats["events"] == 100
        stored, duplicates, dropped = queue.enqueue([event("e104")])
        assert stored == 0
        assert duplicates == 1
        batch = queue.peek(10)
        assert len(batch) == 10
        queue.ack([item["event_id"] for item in batch])
        assert queue.stats()["events"] == 90
    finally:
        queue.close()


def test_state_store_persists_offsets(tmp_path):
    store = StateStore(str(tmp_path))
    store.set_file("/var/log/test.log", {"inode": 42, "offset": 100, "partial": ""})
    store.set_cursor("ssh.service:ssh", "cursor-1")
    store.increment("events_collected", 3)
    store.save()
    reopened = StateStore(str(tmp_path))
    assert reopened.get_file("/var/log/test.log")["offset"] == 100
    assert reopened.get_cursor("ssh.service:ssh") == "cursor-1"


def test_file_tail_tracks_offsets_and_handles_rotation(tmp_path):
    state_dir = tmp_path / "state"
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec  4 12:00:00 host sshd[1]: Failed password for root from 203.0.113.5 port 5000 ssh2\n",
        encoding="utf-8",
    )
    config = AgentConfig(
        server_url="https://monitor.test",
        state_dir=str(state_dir),
        read_from_beginning=True,
        collectors=CollectorsConfig(
            caddy_access_files=[],
            firewall_files=[],
            ssh_auth_files=[str(log)],
            fail2ban_log="",
        ),
    )
    state = StateStore(str(state_dir))
    tail = FileTail(str(log), "ssh")
    first = tail.read(config, state)
    assert len(first) == 1
    assert first[0]["source_ip"] == "203.0.113.5"
    state.save()
    assert tail.read(config, state) == []
    with log.open("a", encoding="utf-8") as handle:
        handle.write(
            "Dec  4 12:00:01 host sshd[1]: Accepted publickey for deploy from 198.51.100.6 port 6000 ssh2\n"
        )
    second = tail.read(config, state)
    assert len(second) == 1
    assert second[0]["classification"] == "Successful authentication"
    # Rotation: rename old and create a new file. The tail reads the new inode.
    os.replace(log, tmp_path / "auth.log.1")
    log.write_text(
        "Dec  4 12:00:02 host sshd[2]: Failed password for admin from 203.0.113.7 port 7000 ssh2\n",
        encoding="utf-8",
    )
    third = tail.read(config, state)
    assert len(third) == 1
    assert third[0]["source_ip"] == "203.0.113.7"


def test_collect_once_only_persists_state_after_queue_commit(tmp_path):
    state_dir = tmp_path / "state"
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec  4 12:00:00 host sshd[1]: Failed password for root from 203.0.113.5 port 5000 ssh2\n",
        encoding="utf-8",
    )
    config = AgentConfig(
        server_url="https://monitor.test",
        state_dir=str(state_dir),
        read_from_beginning=True,
        collectors=CollectorsConfig(
            caddy_access_files=[], firewall_files=[], ssh_auth_files=[str(log)], fail2ban_log=""
        ),
    )
    state = StateStore(str(state_dir))
    events = collect_once(config, state, [FileTail(str(log), "ssh")])
    assert len(events) == 1
    assert not (state_dir / "state.json").exists()
    state.save()
    assert (state_dir / "state.json").exists()


def test_caddy_secrets_never_enter_local_queue(tmp_path):
    import json
    event = parse_access_line(
        json.dumps({
            "ts": 1764850000.0,
            "request": {
                "remote_ip": "203.0.113.9",
                "host": "monitor.test",
                "method": "GET",
                "uri": "/callback?access_token=secret-jwt",
                "headers": {"Authorization": ["Bearer secret-jwt"], "Cookie": ["session=secret"]},
                "tls": {
                    "client_certificate_fingerprint": "fingerprint-not-secret",
                    "client_certificate_subject": "CN=private-client",
                    "client_certificate_serial": "DEADBEEF",
                },
            },
            "status": 200,
        }),
        "file:1:0",
    )
    queue = PersistentQueue(str(tmp_path), max_events=100, max_bytes=1024 * 1024)
    try:
        queue.enqueue([event])
        row = queue._conn.execute("SELECT payload FROM queue").fetchone()
        payload = row["payload"]
        for secret in ("secret-jwt", "CN=private-client", "DEADBEEF", "secret"):
            assert secret not in payload
    finally:
        queue.close()


def test_quarantine_is_bounded(tmp_path):
    queue = PersistentQueue(
        str(tmp_path),
        max_events=100,
        max_bytes=1024 * 1024,
        max_quarantine_events=50,
        max_quarantine_bytes=1024 * 1024,
    )
    try:
        queue.quarantine([event(f"q{i}") for i in range(60)], "test rejection")
        stats = queue.stats()
        assert stats["quarantine_events"] == 50
        assert stats["rejected_total"] == 60
    finally:
        queue.close()


def test_partial_line_is_buffered(tmp_path):
    state_dir = tmp_path / "state"
    log = tmp_path / "auth.log"
    log.write_text("Dec  4 12:00:00 host sshd[1]: Failed password for root from 203.0.113.5 po", encoding="utf-8")
    config = AgentConfig(
        server_url="https://monitor.test",
        state_dir=str(state_dir),
        read_from_beginning=True,
        collectors=CollectorsConfig(
            caddy_access_files=[], firewall_files=[], ssh_auth_files=[], fail2ban_log=""
        ),
    )
    state = StateStore(str(state_dir))
    tail = FileTail(str(log), "ssh")
    assert tail.read(config, state) == []
    with log.open("a", encoding="utf-8") as handle:
        handle.write("rt 5000 ssh2\n")
    events = tail.read(config, state)
    assert len(events) == 1
    assert events[0]["source_ip"] == "203.0.113.5"


def test_collector_health_reports_missing_monitoring_without_runtime():
    config = AgentConfig(
        server_url="https://monitor.test",
        collectors=CollectorsConfig(
            caddy_access_files=[],
            caddy_runtime_files=[],
            caddy_mtls_missing_monitoring=True,
        ),
    )
    health = collector_health(config, [])
    assert health["caddy_access"]["mtls_missing_monitoring"] is True
    assert health["caddy_access"]["mtls_success_monitoring"] is False
    assert health["caddy_runtime"]["configured"] is False
    assert health["caddy_runtime"]["mtls_rejection_monitoring"] is False


def test_config_loads_missing_monitoring_flag(tmp_path):
    from xlab_agent.config import load_config

    config_path = tmp_path / "agent.yaml"
    config_path.write_text(
        "server_url: https://monitor.test\n"
        "collectors:\n"
        "  caddy_mtls_missing_monitoring: true\n",
        encoding="utf-8",
    )
    config = load_config(config_path)
    assert config.collectors.caddy_mtls_missing_monitoring is True
    assert config.collectors.caddy_mtls_success_monitoring is False
