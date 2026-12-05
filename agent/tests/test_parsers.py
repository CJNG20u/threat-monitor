from __future__ import annotations

import json
from datetime import datetime, timezone

from xlab_agent.config import AgentConfig
from xlab_agent.parsers import parse_line
from xlab_agent.parsers.caddy import parse_access_line, parse_runtime_line
from xlab_agent.parsers.fail2ban import parse_fail2ban_line
from xlab_agent.parsers.firewall import parse_firewall_line
from xlab_agent.parsers.ssh import parse_ssh_line

NOW = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)


def caddy_line(**overrides):
    payload = {
        "ts": 1764850000.123,
        "request": {
            "remote_ip": "203.0.113.50",
            "remote_port": "51234",
            "host": "monitor.test",
            "method": "GET",
            "uri": "/health",
            "proto": "HTTP/2.0",
            "headers": {"User-Agent": ["fixture/1.0"], "X-Forwarded-For": ["198.51.100.9"]},
            "tls": {"version": 772, "cipher_suite": 4865, "resumed": False},
        },
        "status": 200,
        "size": 1234,
        "duration": 0.0125,
    }
    payload.update(overrides)
    return json.dumps(payload)


def test_caddy_allowed_request():
    event = parse_access_line(caddy_line(), "file:1:0")
    assert event["source"] == "Caddy"
    assert event["classification"] == "Allowed connection"
    assert event["action"] == "allowed"
    assert event["source_ip"] == "203.0.113.50"
    assert event["domain"] == "monitor.test"
    assert event["destination_port"] == 443
    assert event["protocol"] == "HTTPS"
    assert event["http_status"] == 200
    assert event["response_time_ms"] == 12.5
    assert event["tls_version"] == "TLS1.3"


def test_forwarded_header_only_from_trusted_proxy():
    trusted = [__import__("ipaddress").ip_network("127.0.0.1/32")]
    line = json.loads(caddy_line())
    line["request"]["remote_ip"] = "127.0.0.1"
    line["request"]["headers"]["X-Forwarded-For"] = ["198.51.100.9, 10.0.0.2"]
    event = parse_access_line(json.dumps(line), "file:1:0", trusted)
    # Right-to-left first untrusted hop, not an arbitrary client-supplied value.
    assert event["source_ip"] == "10.0.0.2"
    # Without a trusted peer the header is ignored completely.
    line["request"]["remote_ip"] = "203.0.113.50"
    event = parse_access_line(json.dumps(line), "file:1:0", trusted)
    assert event["source_ip"] == "203.0.113.50"


def test_caddy_403_is_not_country_restriction():
    event = parse_access_line(caddy_line(status=403), "file:1:0")
    assert event["classification"] == "HTTP request denied"
    assert event["classification"] != "Country restriction"
    assert event["action"] == "blocked"


def test_caddy_404_is_not_automatically_attack():
    benign = parse_access_line(caddy_line(status=404, request={**json.loads(caddy_line())["request"], "uri": "/favicon.ico"}), "file:1:0")
    assert benign["classification"] == "Unknown activity"
    assert benign["action"] == "info"
    probe = parse_access_line(
        caddy_line(status=404, request={**json.loads(caddy_line())["request"], "uri": "/.env"}),
        "file:1:0",
    )
    assert probe["classification"] == "Suspicious HTTP request"
    assert probe["action"] == "suspicious"


def test_caddy_auth_failure_and_rate_limit():
    unauthorized = parse_access_line(caddy_line(status=401), "file:1:0")
    assert unauthorized["classification"] == "HTTP authentication failure"
    assert unauthorized["auth_outcome"] == "failure"
    limited = parse_access_line(caddy_line(status=429), "file:1:0")
    assert limited["classification"] == "Rate limit exceeded"
    assert limited["action"] == "suspicious"


def test_caddy_mtls_certificate_and_runtime():
    line = json.loads(caddy_line())
    line["request"]["tls"]["client_certificate_fingerprint"] = "ABC123"
    event = parse_access_line(json.dumps(line), "file:1:0")
    assert event["classification"] == "Allowed connection"
    assert event.get("auth_method") is None
    line["xlab_mtls_authenticated"] = True
    event = parse_access_line(json.dumps(line), "file:1:0")
    assert event["classification"] == "mTLS authentication success"
    assert event["auth_method"] == "mtls-cert"
    assert event["auth_outcome"] == "success"
    assert event["source"] == "Caddy"
    assert event["policy_reason"] == "http_access_mtls_marker"
    line["xlab_mtls_authenticated"] = "true"
    event = parse_access_line(json.dumps(line), "file:1:1")
    assert event["classification"] == "mTLS authentication success"
    line.pop("xlab_mtls_authenticated")
    line["resp_headers"] = {"X-Xlab-Client-Authenticated": ["true"]}
    event = parse_access_line(json.dumps(line), "file:1:2")
    assert event["classification"] == "Allowed connection"
    assert event.get("auth_method") is None
    line.pop("resp_headers")
    line["xlab_mtls_authenticated"] = "false"
    event = parse_access_line(json.dumps(line), "file:1:3")
    assert event["classification"] == "Allowed connection"
    line["xlab_mtls_authenticated"] = 1
    event = parse_access_line(json.dumps(line), "file:1:4")
    assert event["classification"] == "Allowed connection"
    runtime = json.dumps({
        "level": "error",
        "ts": 1764850000.0,
        "msg": "http: TLS handshake error from 203.0.113.9:5000: tls: client didn't provide a certificate",
    })
    mtls = parse_runtime_line(runtime, "journal:caddy:1")
    assert mtls["source"] == "mTLS"
    assert mtls["classification"] == "mTLS certificate missing"
    generic = json.dumps({
        "level": "error",
        "ts": 1764850000.0,
        "msg": "http: TLS handshake error from 203.0.113.10:5000: EOF",
    })
    tls = parse_runtime_line(generic, "journal:caddy:2")
    assert tls["classification"] == "TLS handshake failure"
    assert tls["classification"] != "mTLS rejection"
    assert tls["action"] == "info"


def test_nonstandard_495_496_do_not_assert_certificate_failure_type():
    for status in (495, 496):
        event = parse_access_line(caddy_line(status=status), f"file:1:{status}")
        assert event["classification"] == "HTTP request denied"
        assert event["policy_reason"] == "http_status_unverified"
        assert event.get("auth_method") is None


def test_caddy_mtls_missing_marker_requires_status_zero_and_explicit_true():
    line = json.loads(caddy_line())
    line["status"] = 0
    line["xlab_mtls_missing"] = True
    event = parse_access_line(json.dumps(line), "file:missing:1")
    assert event["source"] == "Caddy"
    assert event["classification"] == "mTLS missing client certificate"
    assert event["action"] == "blocked"
    assert event["auth_method"] == "mtls-cert"
    assert event["auth_outcome"] == "failure"
    assert event["policy_reason"] == "missing_client_certificate"
    assert event["http_status"] == 0
    assert event["destination_port"] == 443
    assert event["protocol"] == "HTTPS"

    line["xlab_mtls_missing"] = "true"
    event = parse_access_line(json.dumps(line), "file:missing:2")
    assert event["classification"] == "mTLS missing client certificate"

    # False/absent/non-boolean markers are not evidence.
    line["xlab_mtls_missing"] = "false"
    event = parse_access_line(json.dumps(line), "file:missing:3")
    assert event["classification"] == "Unknown activity"
    assert event["action"] == "info"
    line["xlab_mtls_missing"] = 1
    event = parse_access_line(json.dumps(line), "file:missing:4")
    assert event["classification"] == "Unknown activity"
    line.pop("xlab_mtls_missing")
    event = parse_access_line(json.dumps(line), "file:missing:5")
    assert event["classification"] == "Unknown activity"

    # A marker without status=0 is not a missing-certificate block.
    line["xlab_mtls_missing"] = True
    line["status"] = 403
    event = parse_access_line(json.dumps(line), "file:missing:6")
    assert event["classification"] == "HTTP request denied"
    assert event["classification"] != "mTLS missing client certificate"
    line.pop("status")
    event = parse_access_line(json.dumps(line), "file:missing:6b")
    assert event["classification"] == "Unknown activity"
    line["status"] = 0

    # Successful mTLS remains a success and is not downgraded by the missing flag.
    line["status"] = 200
    line["xlab_mtls_authenticated"] = True
    event = parse_access_line(json.dumps(line), "file:missing:7")
    assert event["classification"] == "mTLS authentication success"
    assert event["auth_outcome"] == "success"


def test_caddy_mtls_failure_taxonomy_and_privacy():
    cases = [
        ("client didn't provide a certificate", "mTLS certificate missing"),
        ("client certificate has expired or is not yet valid", "mTLS certificate expired"),
        ("client certificate revoked by CRL", "mTLS certificate revoked"),
        ("client certificate is valid for a.example, not b.example", "mTLS hostname mismatch"),
        ("client certificate signed by unknown authority", "mTLS certificate invalid"),
        ("client certificate verified", "mTLS authentication success"),
    ]
    for index, (message, classification) in enumerate(cases):
        event = parse_runtime_line(
            json.dumps({
                "level": "error",
                "ts": 1764850000.0,
                "msg": f"http: TLS handshake error from 203.0.113.9:5000: {message}",
            }),
            f"journal:caddy:{index}",
        )
        assert event is not None
        assert event["classification"] == classification
        assert "raw journal message withheld" in event["raw_log_summary"]
        assert event["policy_reason"] == "tls_handshake"
        assert message not in event["raw_log_summary"]
        assert "authorization" not in event["raw_log_summary"].lower()
        assert "eyJ" not in event["raw_log_summary"]


def test_certificate_maintenance_and_upstream_errors_are_not_mtls():
    for message in (
        "CRL updated successfully",
        "client certificate CRL check failed",
        "certificate renewal completed",
        "signature verified for upstream server certificate",
        "upstream server certificate expired",
        "x509: certificate has expired or is not yet valid",
    ):
        event = parse_runtime_line(
            json.dumps({
                "level": "error",
                "ts": 1764850000.0,
                "msg": f"http: TLS handshake error from 203.0.113.9:5000: {message}",
            }),
            "journal:caddy:maintenance",
        )
        assert event is not None
        assert event["classification"] == "TLS handshake failure"


def test_caddy_access_summary_excludes_sensitive_certificate_and_query_data():
    line = json.loads(caddy_line())
    line["request"]["uri"] = "/callback?access_token=secret-jwt&q=value"
    line["request"]["tls"]["client_certificate_subject"] = "CN=private-client,O=Secret"
    line["request"]["tls"]["client_certificate_serial"] = "DEADBEEF1234"
    line["request"]["headers"]["Authorization"] = ["Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"]
    line["request"]["headers"]["Cookie"] = ["session=secret-cookie"]
    event = parse_access_line(json.dumps(line), "file:1:0")
    assert event["http_path"] == "/callback"
    for secret in ("secret-jwt", "DEADBEEF1234", "CN=private-client", "secret-cookie", "eyJ"):
        assert secret not in event["raw_log_summary"]
        assert secret not in str(event)


def test_caddy_encoded_path_tokens_and_malformed_fields_are_safe():
    line = json.loads(caddy_line())
    line["request"]["uri"] = "/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
    event = parse_access_line(json.dumps(line), "file:1:0")
    assert event["http_path"] == "/[REDACTED]"
    from urllib.parse import quote
    encoded = quote("/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature", safe="")
    line["request"]["uri"] = encoded
    event = parse_access_line(json.dumps(line), "file:1:1")
    assert event["http_path"] == "/[REDACTED]"
    malformed = json.loads(caddy_line())
    malformed["request"]["remote_ip"] = "not-an-ip"
    assert parse_access_line(json.dumps(malformed), "file:1:2") is None
    runtime = json.dumps({
        "level": "error",
        "ts": 1764850000.0,
        "msg": "http: TLS handshake error from not-an-ip:5000: client didn't provide a certificate",
    })
    assert parse_runtime_line(runtime, "journal:caddy:bad") is None
    assert parse_runtime_line('[1,2,3]', "journal:caddy:array") is None
    assert parse_access_line('{"request": []}', "file:1:3") is None
    assert parse_runtime_line('{"request": [], "msg": 12345}', "journal:caddy:num") is None


def test_caddy_runtime_message_tokens_never_reach_event():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
    event = parse_runtime_line(
        json.dumps({
            "level": "error",
            "ts": 1764850000.0,
            "msg": f"http: TLS handshake error from 203.0.113.9:5000: client didn't provide a certificate {token}",
        }),
        "journal:caddy:token",
    )
    assert event is not None
    assert token not in str(event)


def test_caddy_reverse_proxy_failure_and_explicit_geo_evidence():
    failure = parse_access_line(caddy_line(status=502), "file:1:0")
    assert failure["classification"] == "Reverse proxy failure"
    assert failure["action"] == "info"
    geo = json.dumps({
        "level": "info",
        "ts": 1764850000.0,
        "msg": "country geo policy denied request from 203.0.113.9",
    })
    event = parse_runtime_line(geo, "journal:caddy:geo")
    assert event["classification"] == "Country restriction"
    assert event["action"] == "blocked"
    proxy = json.dumps({
        "level": "error",
        "ts": 1764850000.0,
        "msg": "reverse_proxy upstream failed from 203.0.113.10:443: dial tcp: connection refused",
    })
    event = parse_runtime_line(proxy, "journal:caddy:proxy")
    assert event["classification"] == "Reverse proxy failure"


def test_caddy_and_firewall_ids_are_content_based():
    first = parse_access_line(caddy_line(), "file:1:0")
    second = parse_access_line(caddy_line(), "journal:caddy:99")
    assert first["event_id"] == second["event_id"]
    ufw = (
        "Dec  4 11:59:59 host kernel: [12345.678] [UFW BLOCK] IN=eth0 OUT= "
        "MAC=aa:bb SRC=203.0.113.5 DST=192.0.2.10 PROTO=TCP SPT=44444 DPT=22"
    )
    one = parse_firewall_line(ufw, "file:5:0", now=NOW)
    two = parse_firewall_line(ufw, "journal:kernel:5", now=NOW)
    assert one["event_id"] == two["event_id"]


def test_firewall_ufw_ipv4_and_ipv6():
    ufw = (
        "Dec  4 11:59:59 host kernel: [12345.678] [UFW BLOCK] IN=eth0 OUT= "
        "MAC=aa:bb SRC=203.0.113.5 DST=192.0.2.10 LEN=60 PROTO=TCP SPT=44444 DPT=22 WINDOW=64240 SYN"
    )
    event = parse_firewall_line(ufw, "file:5:0", now=NOW)
    assert event["classification"] == "Firewall blocked connection"
    assert event["action"] == "blocked"
    assert event["source_ip"] == "203.0.113.5"
    assert event["destination_port"] == 22
    assert event["protocol"] == "TCP"
    assert event["firewall_engine"] == "ufw"
    assert event["network_interface"] == "eth0"
    assert event["rule_id"] == "UFW BLOCK"

    nft = (
        "Dec  4 11:59:59 host kernel: nft drop: IN=eth0 SRC=2001:db8::5 "
        "DST=2001:db8::10 PROTO=TCP SPT=4444 DPT=443 DROP"
    )
    event6 = parse_firewall_line(nft, "file:5:1", now=NOW)
    assert event6["source_ip"] == "2001:db8::5"
    assert event6["destination_port"] == 443
    assert event6["action"] == "blocked"
    assert event6["firewall_engine"] == "nftables"

    allowed = (
        "Dec  4 11:59:59 host kernel: [UFW ALLOW] IN=eth0 SRC=198.51.100.4 "
        "DST=192.0.2.10 PROTO=TCP SPT=50000 DPT=443 ACCEPT"
    )
    event_allow = parse_firewall_line(allowed, "file:5:2", now=NOW)
    assert event_allow["classification"] == "Allowed connection"


def test_ssh_parsers():
    failed = (
        "Dec  4 11:59:00 host sshd[123]: Failed password for invalid user admin "
        "from 203.0.113.8 port 45678 ssh2"
    )
    event = parse_ssh_line(failed, "file:6:0", now=NOW)
    assert event["classification"] == "SSH authentication failure"
    assert event["username"] == "admin"
    assert event["auth_method"] == "password"
    assert event["source_ip"] == "203.0.113.8"
    assert event["policy_reason"] == "invalid_user"

    accepted = (
        "Dec  4 12:00:00 host sshd[123]: Accepted publickey for deploy "
        "from 198.51.100.20 port 50000 ssh2: RSA SHA256:abc"
    )
    ok = parse_ssh_line(accepted, "file:6:1", now=NOW)
    assert ok["classification"] == "Successful authentication"
    assert ok["auth_method"] == "publickey"
    assert ok["auth_outcome"] == "success"

    ipv6 = (
        "Dec  4 12:00:01 host sshd[123]: Failed publickey for root "
        "from 2001:db8::20 port 50000 ssh2"
    )
    v6 = parse_ssh_line(ipv6, "file:6:2", now=NOW)
    assert v6["source_ip"] == "2001:db8::20"
    assert v6["auth_method"] == "publickey"


def test_journald_message_without_syslog_timestamp_uses_realtime():
    event = parse_ssh_line(
        "sshd[12]: Failed password for root from 203.0.113.30 port 5000 ssh2",
        "journal:ssh:1",
        now=NOW,
    )
    assert event is not None
    assert event["timestamp"].startswith("2026-12-04T12:00:00")


def test_fail2ban_ban_and_unban():
    ban = "2026-12-04 12:00:00,123 fail2ban.actions [999]: NOTICE [sshd] Ban 203.0.113.99"
    event = parse_fail2ban_line(ban, "file:7:0")
    assert event["classification"] == "Fail2Ban ban"
    assert event["source"] == "Fail2Ban"
    assert event["jail"] == "sshd"
    assert event["ban_action"] == "ban"
    unban = "2026-12-04 12:10:00,000 fail2ban.actions [999]: NOTICE [sshd] Unban 203.0.113.99"
    event = parse_fail2ban_line(unban, "file:7:1")
    assert event["classification"] == "Fail2Ban unban"
    # journald form without a timestamp is accepted when a realtime timestamp is supplied.
    journal = "NOTICE [sshd] Ban 203.0.113.100"
    event = parse_fail2ban_line(journal, "journal:f2b:1", now=NOW)
    assert event["classification"] == "Fail2Ban ban"


def test_redaction_removes_credentials():
    line = caddy_line(
        request={
            **json.loads(caddy_line())["request"],
            "uri": "/login?token=supersecret&x=1",
            "headers": {
                "User-Agent": ["fixture"],
                "Authorization": ["Bearer abcdefghijklmnop"],
                "Cookie": ["session=secretvalue"],
            },
        }
    )
    event = parse_access_line(line, "file:1:0")
    assert event["http_path"] == "/login"
    assert "supersecret" not in event["http_path"]
    assert "supersecret" not in event["raw_log_summary"]
    assert "abcdefghijklmnop" not in event["raw_log_summary"]
    assert "?" not in event["http_path"]


def test_parse_dispatch_and_invalid_lines():
    config = AgentConfig(server_url="https://monitor.test")
    assert parse_line("ssh", "random cron line", "file:1:0", config) is None
    assert parse_line("caddy_access", "not-json", "file:1:0", config) is None
    assert parse_line("firewall", "no useful fields", "file:1:0", config) is None
