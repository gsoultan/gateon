# Threat Correlation & SIEM Export

Gateon already records individual security detections (brute-force attempts,
exploit scans, WAF blocks, rate-limit hits, impossible travel, bot/GeoIP blocks,
behavioral/DGA anomalies, etc.) via `telemetry.RecordSecurityThreat`. This guide
covers two features built on top of that stream that turn Gateon into a
Wazuh-like sensor:

1. **Correlation engine** — aggregates related detections from the same source
   into higher-level **incidents** annotated with **MITRE ATT&CK** techniques.
2. **SIEM export** — ships threats and incidents to an external SIEM/log
   collector (Wazuh indexer, Elasticsearch/OpenSearch, Splunk, syslog).

Both are dependency-free (standard library only) and run off the request hot
path. The correlation engine **always runs** and logs incidents; SIEM export is
**opt-in** via environment variables.

> **Surfaced in the UI.** Correlated incidents are retained in-process and exposed
> at `GET /v1/security/incidents` (RBAC: global read), rendered in the Security Hub
> **Incidents** tab with MITRE ATT&CK technique chips, contributing signal types
> and source. SIEM exporter health (enabled/endpoint/format/transport + shipped/
> dropped/error counts, never the bearer token) is included in
> `GET /v1/security/posture` and shown as a status card on the same tab. The
> security analysis engine also runs on a background loop (every minute) so
> reputation/coordinated-scan/multi-IP threats are recorded continuously rather
> than only while the Diagnostics page is open.

---

## How it fits together

```
RecordSecurityThreat  ──▶  ThreatBroadcaster  ──▶  threat pipeline (cmd/gateon)
                                                      │
                                   ┌──────────────────┼─────────────────────┐
                                   ▼                                          ▼
                        correlation.Engine                         siem.Shipper (optional)
                     (sliding window, MITRE)                      (json / cef / syslog)
                                   │                                          ▲
                                   └── OnIncident ─▶ log + ship incident ─────┘
```

- Every recorded threat that is held against its source is converted into a
  `correlation.Signal` and observed by the engine. Three kinds are recorded and
  shipped but never correlated (ADR 0055): a threat the client did not choose to
  send (a cross-site trap load, loopback, a data leak in a response it was
  served), a match a control did not act on (an audit-only WAF, a WAF match below
  the blocking threshold), and a refusal of an earlier decision (a shun or IP
  reputation feed listing, a fingerprint block, a reputation refusal). Serving a
  challenge records no threat at all.
- When enough related signals appear from one source within the window, an
  `Incident` is raised (logged as a warning, and shipped to the SIEM if enabled).
- Raw threats can optionally also be shipped (`GATEON_SIEM_RAW_THREATS=true`).

---

## Correlation engine

A source is a **client build on one network**: the fingerprint's class on the
source address's /24 (IPv4) or /64 (IPv6), or the address alone when there is
no fingerprint -- the identity a reputation score is kept for. A fingerprint
names a browser build, not a client, so the same build on two networks is two
sources, and an incident's response reaches only the network that produced it.
A signal with no address is not correlated. Within a sliding **window**, signals
are accumulated; an incident is raised when either:

- the number of signals reaches **MinSignals** (default `3`), or
- the cumulative score reaches **MinScore** (disabled by default).

A **re-alert interval** (default `1m`) debounces repeated alerts for the same
active source, preventing alert storms. Idle sources are garbage-collected after
the window elapses, and both the number of tracked sources and the signals
retained per source are bounded for memory safety.

Each incident carries the deduplicated **MITRE ATT&CK techniques** implied by its
signal types, e.g.:

| Threat type | MITRE technique(s) |
|-------------|--------------------|
| `brute_force_attempt` | T1110 Brute Force |
| `exploit_scan` | T1190 Exploit Public-Facing Application, T1595 Active Scanning |
| `probe_detected` / `api_fuzzing` | T1595 Active Scanning |
| `dga_detected` | T1568.002 Domain Generation Algorithms |
| `rate_limit` / `error_rate_spike` / `latency_spike` | T1499 Endpoint DoS |
| `waf_block` / `sql_injection` / `security_threat` | T1190 Exploit Public-Facing Application |
| `bot_detected` / `behavioral_anomaly` | T1071 Application Layer Protocol |
| `geoip_block` | T1090 Proxy |
| `impossible_travel` / `device_posture_change` | T1078 Valid Accounts |

The current defaults are conservative; the engine is tuned in code via
`correlation.Config`.

---

## SIEM export

Enable export by setting `GATEON_SIEM_ENDPOINT`. The exporter ships events
asynchronously over a bounded queue — if the queue is full, events are **dropped
and counted** rather than blocking the proxy.

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `GATEON_SIEM_ENDPOINT` | _(unset → disabled)_ | URL (`http`) or `host:port` (`udp`/`tcp`). Setting it enables export. |
| `GATEON_SIEM_ENABLED` | `true` when endpoint set | Set to `false` to disable without removing the endpoint. |
| `GATEON_SIEM_FORMAT` | `json` | Wire format: `json`, `cef`, or `syslog` (RFC 5424). |
| `GATEON_SIEM_TRANSPORT` | `http` | `http`, `udp`, or `tcp`. |
| `GATEON_SIEM_TOKEN` | _(unset)_ | Optional bearer token sent as `Authorization` (HTTP only). |
| `GATEON_SIEM_QUEUE_SIZE` | `2048` | Bounded async queue size. |
| `GATEON_SIEM_TIMEOUT` | `5s` | Per-send timeout (e.g. `5s`, `500ms`). |
| `GATEON_SIEM_RAW_THREATS` | `false` | Also ship every individual threat, not just incidents. |

### Examples

Ship correlated incidents to an OpenSearch/Wazuh-style HTTP collector as JSON:

```sh
export GATEON_SIEM_ENDPOINT="https://siem.example.com/ingest"
export GATEON_SIEM_TOKEN="$SIEM_INGEST_TOKEN"
```

Ship to a syslog collector over UDP in CEF (also forward raw threats):

```sh
export GATEON_SIEM_ENDPOINT="logs.example.com:514"
export GATEON_SIEM_TRANSPORT="udp"
export GATEON_SIEM_FORMAT="cef"
export GATEON_SIEM_RAW_THREATS="true"
```

### Wire formats

- **json** — newline-delimited JSON objects (`{timestamp, kind, name, severity,
  source_ip, message, fields}`), ideal for Elastic/OpenSearch/Wazuh/Splunk HEC.
- **cef** — ArcSight Common Event Format:
  `CEF:0|JetBrains|Gateon|<version>|<kind>|<name>|<0-10 severity>|src=… cs_mitre=…`.
- **syslog** — RFC 5424 with a `[gateon@0 …]` structured-data block (facility
  `local0`).

---

## Wardeon export

Gateon can send every recorded threat and correlated incident to a
[Wardeon](https://github.com/gsoultan/wardeon) hub. Unlike the SIEM export
above it is set in the dashboard, under **Settings → Integrations →
Wardeon**, and applies on save without a restart (ADR 0116).

| Setting | Meaning |
| :--- | :--- |
| Hub URL | The hub's base URL, such as `http://127.0.0.1:7880`. |
| Token | Optional, sent as `Authorization: Bearer`. Write-only; `$env:NAME` works. Needs `https://` unless the hub is on this host's loopback. |
| Sender name | How the hub names this gateway. Empty uses `gateon@<host name>`. |
| Let the hub block addresses | Off by default. Needs the token, which must be the key the hub gave for this sender name. See below. |

Events go out as binary protobuf over `wardeon.v1.IngestService/Push`, up to
256 events or 512 KiB a batch, with source `gateon.waf` (threats) or
`gateon.correlation` (incidents) and ECS field names. They wait in a bounded
queue: 512 events on `minimal`, 2,048 on `standard`, 16,384 on `enterprise`,
or `GATEON_WARDEON_QUEUE_SIZE`. When the hub is down, a failed batch is
retried as is and new events are dropped and counted once the queue is full;
no request ever waits. The security posture report (`GET
/v1/security/posture`, field `wardeon`) and the settings card show what was
sent, dropped and refused, and the last failure.

### Blocks the hub asks for

With **Let the hub block addresses** on, the gateway keeps one call open to the
hub (`wardeon.v1.ResponseService/TakeActions`) and blocks the addresses that
someone at the hub, or one of its playbooks, asks for (ADR 0117). Nothing
connects to the gateway for it. Gateways of one hub each need a sender name and
a key of their own.

- A block holds on every entrypoint and route, on open connections and, with
  eBPF on, in the kernel: it is an ordinary block under **Security → Blocks →
  IP Mitigations**, with the number of the hub's action as its reason.
  **Allow** there ends it, and the hub is told within five minutes.
- It lasts from a second to 31 days and ends by itself, also when the hub is
  gone. At most 2,000 of them stand at a time.
- An address that an operator or the gateway blocked for longer stays blocked
  as it is. The hub cannot lift that one.
- **Never blocked**, and the hub is told why: an address of this host, a proxy
  in front (`GATEON_TRUSTED_PROXIES`, Cloudflare when it is trusted), anything
  on `GATEON_MITIGATION_ALLOWLIST`, a name server this host uses, the hub,
  Redis, a PostgreSQL database, and the target of any service. An IPv6 block
  covers the whole /64, and so does this check. Backends found by Consul or
  Kubernetes discovery are not looked up: put them on the allowlist.
- Each block and each release is in the audit log as `wardeon_block` and
  `wardeon_unblock`.

Turning the switch off stops the asking. Blocks that stand keep their end; lift
one from the list to end it sooner.

## Graduated incident mitigation

Correlated incidents drive **graduated, confidence-aware mitigation** of the
offending source (`internal/security/mitigation`). The design favours reversible,
escalating responses so legitimate heavy traffic is not knocked offline:

- **Signal diversity guard.** A single legitimate high-traffic client typically
  trips ONE signal type repeatedly (e.g. `rate_limit`); a real attack trips
  DIVERSE types. Active mitigation therefore requires a minimum number of
  **distinct** signal types (default 2), not just a raw count.
- **Allowlist.** Trusted CIDRs (and all loopback/private/link-local sources) are
  never actively mitigated.
- **Escalation tiers:** medium → moderate reputation penalty (tightens the WAF's
  adaptive anomaly threshold and hardens PoW); high/critical → heavy penalty
  (near-block via WAF); critical + ≥3 distinct signals → optional hard eBPF shun.
  The penalty lands once, on the incident source's build on the source's
  network, never on another network that runs the same browser.
- **Self-healing.** Reputation recovers over time if the behaviour stops, so a
  false positive degrades gracefully rather than permanently blocking.

| Variable | Default | Description |
|----------|---------|-------------|
| `GATEON_MITIGATION_ENABLED` | `true` | Master switch for active mitigation (flag-only when false). |
| `GATEON_MITIGATION_AUTO_SHUN` | `false` | Enable hard eBPF shunning for critical multi-signal incidents (requires eBPF privileges). |
| `GATEON_MITIGATION_ALLOWLIST` | _(unset)_ | Comma-separated CIDRs/IPs that must never be actively mitigated. See below — it covers the whole gateway, not just correlated incidents. |

### What the allowlist covers

Sources matching `GATEON_MITIGATION_ALLOWLIST` are exempt from the active
mitigations that act on an address's history:

| | |
| :-- | :-- |
| Reputation blocker | no 403, whatever the score |
| IP reputation feed | a listed address is served (ADR 0044) |
| Address blocks and shuns | recorded, not enforced, here or in the kernel (ADRs 0032, 0035) |
| Honeypot | trap hits are recorded, the address is not banned |
| Tarpit | no progressive delay |
| Proof-of-work | no challenge |
| Correlated incidents | no reputation degradation, no eBPF shun |

The **JavaScript challenge** (bot management) is not on that list: it is a
property of the route, not a judgement on the address, so an allowlisted client
is challenged like any other on a route that carries it (ADR 0045). If a trusted
client cannot run JavaScript, give it a route without the challenge.

Accepts both CIDRs and bare addresses (`203.0.113.0/24, 198.51.100.7`), IPv4 and
IPv6. A v4-mapped IPv6 address matches its IPv4 prefix, because it is the same
host arriving over a dual-stack listener.

**It exempts enforcement, never observation.** An allowlisted source still has its
threats recorded, still appears in the dashboard and still feeds correlation. That
is deliberate: an operator allowlists their own pentest team to stop it being
blocked, not to stop seeing what it found, and a control that hid the evidence
along with the block would be worse than no allowlist at all.

Use it for the sources whose refusal is a self-inflicted outage: your office
egress, your monitoring vendor, your own security team's scanner, a partner
integration that legitimately looks like a bot. Do not use it to silence a false
positive — that is what an app profile scope or a WAF exception is for
(`doc/waf-app-profiles.md`), and the allowlist would turn off every other control
for that source at the same time.

Note that correlated-incident handling additionally never mitigates loopback,
RFC1918 and link-local sources. That broader rule is deliberately **not** applied
to the request path: extending it there would silently disable the reputation
blocker and the honeypot on any deployment whose proxy does not set forwarding
headers correctly, because every client would resolve to a private address.

## Security & resource notes

- The exporter and correlation engine never block request handling: ingestion is
  non-blocking and overflow is dropped (and counted via shipper `Stats`).
- A bearer token is the only secret used; it is read from the environment and
  never logged.
- Memory is bounded: the correlation engine caps tracked sources and signals per
  source and GCs idle sources; the shipper queue is bounded.
- All goroutines stop when the server context is cancelled; the shipper performs
  a best-effort flush of queued events on shutdown.
