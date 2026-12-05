# Log collection and classification

## Caddy

### Access logs

Use JSON format and a rotating file:

```caddyfile
monitor.example.com {
    log {
        output file /var/log/caddy/access.json {
            roll_size 50MiB
            roll_keep 10
        }
        format json
    }
}
```

The agent reads fields available in Caddy's JSON access record:

- `ts`, `request.remote_ip`, `request.remote_port`
- `request.host`, `request.method`, `request.uri`, `request.proto`
- `request.headers.User-Agent`
- `request.tls.version`, `request.tls.cipher_suite`
- client certificate fields under `request.tls`
- `status`, `size`, `duration`

### Runtime logs

Caddy writes structured JSON runtime logs. When run as `caddy.service`, read them
from journald (`collectors.journald.caddy_units`). Alternatively write them to a
file and set `caddy_runtime_files`.

### Classification rules

| Evidence | Classification | Notes |
| --- | --- | --- |
| 2xx/3xx without client-cert evidence | Allowed connection | Not proof of authentication |
| 2xx/3xx with top-level `xlab_mtls_authenticated=true` | mTLS authentication success | Explicit Caddy boolean marker; never HTTP status alone |
| 401 | HTTP authentication failure | Explicit HTTP auth challenge/failure |
| 403 | HTTP request denied | Policy cause is not asserted |
| 403/404 matching known probe paths | Suspicious HTTP request | Blocked for 403; suspicious for 404 |
| 429 | Rate limit exceeded | Explicit rate-limit response |
| `xlab_mtls_missing=true` **and** `status=0` | mTLS missing client certificate | Both explicit marker and abort status required |
| 495/496 | HTTP request denied | Nonstandard status alone does not assert a certificate cause |
| Runtime log: missing/invalid/expired/revoked client certificate | Specific mTLS certificate category | Only certificate-specific evidence |
| Runtime log: certificate hostname mismatch | mTLS hostname mismatch | Only explicit name/SAN evidence |
| Runtime log: client certificate verified | mTLS authentication success | Explicit runtime success evidence |
| Runtime log: other TLS handshake error | TLS handshake failure (informational) | Never called mTLS |
| Runtime log: explicit geographic policy denial | Country restriction | Only when Caddy says country/geo was denied |
| 502/503/504 or explicit reverse-proxy failure | Reverse proxy failure | Informational, not an attack |
| 404 benign path | Unknown activity | Not automatically an attack |
| 5xx | Unknown activity / reverse proxy failure | Upstream/server observation |

Probe path patterns are conservative (dotfiles, traversal, WordPress/XML-RPC,
actuator, CGI, `/etc/passwd`, common admin/phpMyAdmin paths).

### mTLS evidence categories

| Evidence | Classification |
| --- | --- |
| Access 2xx/3xx with `xlab_mtls_authenticated=true` | `mTLS authentication success` |
| Access `xlab_mtls_missing=true` and `status=0` | `mTLS missing client certificate` |
| Access `status=0` without the missing marker | Ordinary aborted request / `Unknown activity` |
| Access 495/496 | `HTTP request denied` |
| Runtime explicitly says no/missing client certificate | `mTLS certificate missing` |
| Runtime explicitly says expired/not yet valid | `mTLS certificate expired` |
| Runtime explicitly says revoked/CRL/revocation | `mTLS certificate revoked` |
| Runtime explicitly says hostname/name/SAN mismatch | `mTLS hostname mismatch` |
| Runtime client-certificate failure without a specific category | `mTLS certificate invalid` |
| Generic TLS handshake failure without certificate evidence | `TLS handshake failure` |
| Explicit Caddy geographic policy denial | `Country restriction` |

HTTP 401 remains an HTTP authentication failure, not an mTLS failure. HTTP 403
is not automatically geographic. An HTTP 200 without a client certificate is an
allowed HTTP event, never an authentication success. Caddy runtime messages are
used only to derive the allowlisted category; the raw journal message is never
persisted or transmitted.

400 requests are not “blocked” unless the status/evidence is a denial
(401/403/405/429/495/496). A 404 probe is “suspicious”, not “blocked”.

### Forwarded IP headers

Forwarded headers are used only if the direct peer is in `trusted_proxies` and
only after walking right-to-left past trusted hops. Without that configuration
the agent uses Caddy's `remote_ip`. This prevents arbitrary source-IP spoofing.

## Firewall

### UFW

```bash
sudo ufw logging low
```

Then configure either `/var/log/ufw.log` or journald/the kernel source.

Parsed fields: `SRC`, `DST`, `PROTO`, `SPT`, `DPT`, `IN`, UFW prefix/action.
IPv4 and IPv6 are supported.

### nftables

Example rate-limited rule (review and apply manually; this project never changes
firewall rules):

```bash
sudo nft add rule inet filter input \
  limit rate 10/minute burst 20 packets \
  log prefix "xlab-drop " flags all \
  counter drop
```

Read the kernel journal:

```yaml
collectors:
  firewall_engine: "nftables"
  journald:
    firewall_units: ["kernel"]
```

### iptables

```bash
sudo iptables -I INPUT -m limit --limit 10/min -j LOG \
  --log-prefix "xlab-drop " --log-level 4
```

### Actions

- UFW BLOCK / LIMIT / DROP / REJECT / DENY → blocked.
- ACCEPT / ALLOW → allowed.
- Other lines → informational/unknown.

Rate-limited logging underrepresents traffic. Unlogged traffic cannot be
counted. Blocked packets are not automatically classified as attacks; possible
port scans are detected from distinct destination ports per source over a
configurable pattern threshold/range.

## SSH

Sources:

- `/var/log/auth.log`
- journald units `ssh.service`, `sshd.service`

Recognized:

- `Failed password for ...`
- `Failed publickey for ...`
- `Failed keyboard-interactive for ...`
- `Invalid user ...` (when part of a failure line)
- `Accepted ...`
- maximum authentication attempts
- PAM authentication failure
- connection closed/reset

Extracted: source IP, timestamp, username, auth method, outcome. Passwords and
private keys are never read or stored. A semantic dedupe key prevents the
standalone “Invalid user” line and the following “Failed password” line from
being counted twice.

Brute-force alerts group failures per source IP over the configured window and
threshold. No automatic banning is performed.

## Fail2Ban

Optional. Configure `fail2ban_log` and/or `fail2ban_units`. Recognized actions:
`Ban`, `Restore Ban`, `Unban`. Jail, source IP and timestamp are extracted.
Banned IPs are shown only when ban evidence exists; expiry is “Unknown” unless a
log explicitly provides it.

## Log rotation

File collectors track inode, byte offset and trailing partial lines in
`/var/lib/xlab-agent/state.json`. Rotation (new inode) starts reading the new
file at its beginning. Journald uses persistent cursors; an expired cursor falls
back to the configured bounded lookback. State is written atomically with mode
0600 **after** the corresponding events are committed to the durable queue.

Caddy/firewall event IDs are derived from normalized content (not just the log
source position), so the same event seen through a file and journald is
deduplicated locally. SSH/Fail2Ban already use semantic IDs. This prevents
double-counting when both sources are enabled and does not merge distinct events
whose raw content differs.

## Redaction

Caddy access summaries are reconstructed from allowlisted fields and never
contain the raw JSON line, query parameters, certificate subjects/serials,
cookies, authorization headers or JWTs. Caddy runtime events contain only the
classification, peer address, timestamp and bounded generic evidence.

Before transmission, the agent redacts:

- `Authorization`, `Proxy-Authorization`, cookies, set-cookie
- passwords, tokens, session IDs, CSRF tokens, API keys, client secrets
- sensitive query parameters in URLs
- PEM private keys/certificate blocks
- control characters and excess length

The backend applies the same class of redaction again before storage.
