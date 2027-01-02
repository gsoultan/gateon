<!--
Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
SPDX-License-Identifier: MIT
-->

# Deployment sizing

Gateon targets a **2 core / 2 GB** host. This page records what that was
measured to mean, how to re-measure it, and which knobs move it.

## What was measured

`TestSoakOnDeploymentBudget` runs the real binary with the Go runtime pinned to
the target budget and drives sustained load through it.

**2026-09-07 — 2 cores, 1536 MiB runtime limit, 45s at concurrency 24:**

| | |
| :--- | :--- |
| Throughput | 10,651 req/s (479,317 requests, 0 failed) |
| Latency | p50 1.5ms · p90 4.8ms · p99 11.4ms · max 54.8ms |
| Resident memory | 131 MB idle · 140 MB peak · 121 MB after load stopped |
| Goroutines | 127 idle → ~145 under load |

**What was in the request path:** the `/test` route runs the headers
middleware, the WAF in **blocking** mode (`audit_only: false`, SQLi + XSS + LFI
+ RCE detectors, anomaly threshold 5) and CORS. This is not a bare proxy
measurement — every one of those 479,317 requests was inspected and scored.

The headline is the memory. Gateon holds around **140 MB of a 2 GB host** under
sustained load — roughly 7% — so the target is not a tight fit, it has an order
of magnitude of headroom. Two cores serve five figures of requests per second
through a blocking WAF with a single-digit-millisecond median.

A second run at 30s measured 7,489 req/s and p99 16.2ms. Run-to-run spread on a
shared machine is wide; treat a single number as an order of magnitude, not a
figure.

## What the measurement is not

Read these before quoting the numbers.

- **It is not a cgroup.** `GOMAXPROCS` and `GATEON_MEMORY_LIMIT` hold the Go
  runtime to the budget, which is the part Gateon controls. The kernel is not
  stopping the process from exceeding it. This catches a gateway that *wants*
  more than the target has; it does not reproduce what the OOM killer does when
  it gets it.
- **The load generator is not inside the budget.** The client and the mock
  backend run on the same machine, outside the two cores. A real 2-core host also
  spends those cores on its network stack. Read the throughput as the gateway's
  own appetite, not as a capacity figure for the target.
- **It is one route, one backend, small responses.** Large bodies, many routes,
  a higher WAF paranoia level and trace storage all cost more. The tier defaults
  below exist for exactly that reason. Request bodies in particular are not
  exercised here: these are GETs, so the WAF's body-inspection path — the
  expensive half — is not on this measurement.

## Re-measuring

```bash
GATEON_SOAK_TEST=1 go test ./tests/e2e/ -run TestSoakOnDeploymentBudget -v -timeout 15m
```

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `GATEON_SOAK_TEST` | unset | Must be `1`; the soaks are opt-in because they build and run the binary |
| `GATEON_BUDGET_CORES` | `2` | `GOMAXPROCS` for the gateway process |
| `GATEON_BUDGET_RUNTIME_MIB` | `1536` | `GATEON_MEMORY_LIMIT`, in MiB |
| `GATEON_SOAK_SECONDS` | `60` | Load duration |

The assertions are anchored to the run above with room for slower hardware, not
to the host budget alone: a ceiling of 1740 MB against an observed 140 MB would
let a twelvefold regression pass. There are two memory lines — 512 MB flags a
structural regression while there is still plenty of host left, and 1740 MB is
the point where the host itself is in trouble.

The companion soaks are worth running in the same session:

```bash
GATEON_SOAK_TEST=1 go test ./tests/e2e/ -run 'TestSoakStability|TestGracefulDrain' -v -timeout 15m
```

`TestSoakStability` watches for leaks unconstrained; `TestGracefulDrain` checks
that the gateway drains in-flight requests and exits on its own when signalled,
which is what every rolling deploy depends on. Measured drain: **1.6s** with 8
requests in flight against a 2s backend.

## Knobs

| Variable | Default | Effect |
| :--- | :--- | :--- |
| `GATEON_PROFILE` | `standard` | Tier: `minimal`, `standard`, `enterprise`. Sizes correlation tracking, trace sampling, CMS sketches, Pebble cache and retention. Wins over the stored config so a container can pin its footprint. |
| `GATEON_MEMORY_LIMIT` | 85% of the cgroup's `memory.max`, else unset | Soft memory limit (`512MiB`, `1GiB`, or raw bytes) applied via `debug.SetMemoryLimit`. Makes the GC work harder rather than letting the process grow. `GOMEMLIMIT` is honoured natively too. With neither set, it is derived from a cgroup v2 memory limit when there is one -- the packaged unit's `MemoryMax=90%`, a container's `--memory`. |
| `GATEON_UPDATE_CHECK` | on | `false` stops the daily check for a newer release, whatever the dashboard setting says. For a host that must make no outbound request of its own (ADR 0085). |
| `GATEON_UPDATE_SOURCE` | `https://github.com/gsoultan/gateon/releases` | Where the release check reads `latest/download/checksums.txt` and `.sig` when Settings names no source: a mirror laid out as GitHub's releases are. `https://` only, or `http://` to loopback. |
| `GATEON_UPDATE_AUTO_INSTALL` | off on every profile | `true` installs a verified newer release inside the maintenance window without being asked; `false` forbids it. Either wins over the dashboard setting (ADR 0087). |
| `GATEON_UPDATE_AUTO_SCOPE` | `patch` | How far an automatic install may go when Settings names no scope: `patch`, `minor` or `major`. |
| `GATEON_UPDATE_WINDOW` | `02:00-04:00` on every profile | The daily window, host-local `HH:MM-HH:MM`, in which an automatic install may start when Settings names none. An end before the start runs through midnight. |
| `GATEON_UPGRADE_READY_TIMEOUT` | `90s` on every profile | How long a newly installed binary has to report ready before the upgrade helper puts the previous one back. A Go duration, held between `15s` and `15m`. |
| `GATEON_MIGRATION_BACKUP` | on, on every profile | `false` skips copying a SQLite database to `<database>.pre-upgrade.bak` before a newer gateway migrates it. Saves disk equal to the database; a failed upgrade that migrated is then not rolled back. |
| `GATEON_SOCKET_HANDOFF` | on, on every profile | `false` stops the gateway handing its listening sockets to systemd. A restart then closes and rebinds every listener, and connections made in between are refused. No effect outside systemd. ADR 0092. |
| `GATEON_UPDATE_CHECK_INTERVAL` | `24h` on every profile | How often the gateway checks, as a Go duration, held between `1h` and `720h`. Each check is two requests of a few kilobytes. |
| `GATEON_FILE_SCAN_MAX_CONCURRENT` | 2 / 4 / 8 by profile | How many uploads a `file_security` route buffers and scans at once when the route sets no `max_concurrent_scans`. Each scan holds the whole body and then the part it inspects, so about 2 × this × `GATEON_FILE_SCAN_MAX_MB` is resident at the worst case: ~64 MiB on `minimal`, ~512 MiB on `standard`. |
| `GATEON_FILE_SCAN_MAX_MB` | 16 / 64 / 64 by profile | The largest upload body a `file_security` route accepts when the route sets no `max_scan_bytes`; a larger one is refused with 413. |
| `GATEON_TRACE_STORE_MAX_MB` | 256 / 2048 / 20480 by profile | The most disk the live trace store's tables may take; past it the oldest traces are evicted whatever their age. The write-ahead log adds up to a few memtables (about 16 MiB on `standard`). Trace writes also stop while the disk has less free than a twentieth of it (at least four memtables, at most 1 GiB). See [storage-retention.md](storage-retention.md). |
| `GATEON_WAF_AUDIT_LOG_MAX_MB` | 32 / 128 / 512 by profile | The most one WAF audit log under `<data-dir>/audit/waf/` and its rotated copy `name.1` may hold together; `0` lifts it. There is one log for the gateway-wide WAF and one for each route with its own WAF. See ADR 0112. |
| `GATEON_THREAT_FOLD_WINDOW_SECONDS` | 300 / 60 / 60 by profile | How long a refusal repeated for the same reason (a shunned address, a rate limit, a geofence) is counted on the row of its first occurrence instead of adding a threat row and an audit row per request. `0` keeps a row per request. `GATEON_THREAT_FOLD_MAX_OPEN` (1024 / 4096 / 16384) bounds the rows open at once. See ADR 0114. |
| `GATEON_ACCESS_LOG_MAX_PER_SECOND` | 50 / 100 / 200 by profile | The most access-log lines written in one second across the gateway; `0` lifts it. Keeps the access log under journald's default rate limit (10000 lines in 30 s), past which journald drops the service's ERRORs and security events too. A WARN once a minute says how many were left out. |
| `GATEON_ACCESS_LOG_SAMPLE_RATE` | 1 | One request in so many is written in the access log; `0` writes none. |
| `GOMAXPROCS` | from cgroup | Go 1.25+ derives this from cgroup CPU bandwidth, so a container with a CPU limit is usually already correct. Set it explicitly if not. |
| `GOGC` | `100` | Standard Go GC tuning. Lower trades CPU for memory. |

On a 2 GB host, set `GATEON_MEMORY_LIMIT` to around **1536MiB** rather than the
full 2 GB: the limit governs the Go runtime, and the kernel, the container
runtime and any sidecar still need the difference. The packaged systemd unit
does this for you: `MemoryMax=90%` is ~1.8 GiB on that host, and gateon takes
85% of it, ~1.5 GiB, as its soft limit unless `GATEON_MEMORY_LIMIT` or
`GOMEMLIMIT` says otherwise. The startup log's `gomemlimit_bytes` shows what is
in force.

`minimal` exists for hosts smaller than the target — it disables correlation
tracking and trace storage, the two subsystems whose cost scales with traffic
rather than with configuration.
