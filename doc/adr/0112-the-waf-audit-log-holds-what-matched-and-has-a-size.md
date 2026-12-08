# 112. The WAF audit log holds what matched, and has a size

Date: 2026-12-07

## Status

Accepted. `data` drives: it is the largest thing gateon writes to disk. `sec`
challenges what stops being recorded and what a rotation may lose. `ops`
co-signs a changed default and a new tunable. `conc` notes that a lock taken
on every request goes away.

## Context

A measurement of where gateon's disk goes on the `standard` tier (40,000 mixed
requests, then a 60,000-request attack flood, SQLite) found the WAF audit log
under `<data-dir>/audit/waf/` to be the biggest grower. It also had no bound:

- It took a `"reason":"no_match"` line, about 220 bytes, for **every** request
  the WAF inspected: 38,125 lines for about 38,000 requests. At 100 requests a
  second that is about 1.9 GB a day.
- Nothing rotated it, capped it or deleted it. Retention, the archives and the
  trace budget (ADR 0049) all leave it alone.
- The cause was the default. `WafConfig.audit_log_relevant_only` is a plain
  proto `bool`, so an install that never set it reads `false`. Route WAFs
  inherit the global value (`inheritedSettings`). A route WAF parsed on its own
  read unset as `true`, and the dashboard's route editor showed unset as off.
  That was three answers to one setting.
- The code assumed the opposite. `auditLog` serialised writes through a mutex
  because "the volume is bounded by the number of requests that actually match
  a rule". With the default inverted, every request took that lock and made a
  `write(2)`.

Clean requests are already recorded elsewhere: the trace store keeps every
request, and the access log is capped (ADR 0049). The WAF audit log's job is to
explain WAF decisions, and an allowed request with nothing matched has nothing
to explain.

## Decision

**Relevant only by default.** A new field, `WafConfig.audit_log_all_requests`
(45), turns on a line for every request. Its zero value is the cheap choice,
which a `bool` default has to be. The engine resolves the global WAF as
`audit_log_relevant_only || !audit_log_all_requests`, so the older field is
still read, and `true` there keeps the log to relevant requests whatever the
new one says. Route WAFs keep their own key. The route editor now shows unset
as on, which is how the route WAF reads it. The global WAF settings show
**Audit log every request**, which is disabled while `audit_log_relevant_only`
holds the log to relevant requests. `Effective` reports the resolved value, so
REST, gRPC and the dashboard are checked against what the engine does
(`TestWAFAuditAllRequestsTakesEffectOnEveryTransport`).

**A size, per log.** Each audit log is written through
`internal/middleware/security/waf/auditfile`: the file being written and one
rotated generation, `name.1`. Together they never exceed the profile's bound.
The file rotates when the next line would take it past half the bound. A
route's confined log rotates through the same `os.Root` it was opened with
(ADR 0078), so a rename cannot leave the audit directory.

| Profile | Bound per log (with its `.1`) |
| :--- | ---: |
| minimal | 32 MiB |
| standard | 128 MiB |
| enterprise | 512 MiB |

`GATEON_WAF_AUDIT_LOG_MAX_MB` overrides it, and `0` lifts it.

**An upgrade gives the disk back.** A log already larger than half the bound
when it is opened keeps its newest half, starting from a whole line, as `.1`.
The rest is dropped, and a WARN says how many bytes. Keeping the old file whole
as `.1` would have left the existing gigabytes in place until the next rotation.

## Consequences

- On a default install, the WAF audit log grows only with matched and blocked
  requests, and never past the bound per log. The total is the bound times the
  number of WAF audit logs: the global one plus one per route with its own WAF.
- Clean requests no longer take a lock and a file write in the WAF.
- **What is lost.** Allowed requests that matched nothing are no longer in the
  WAF audit log unless someone asks for them. Lines older than the rotated
  generation are gone too, and so is the older part of a pre-existing log at
  the first start after the upgrade. Anyone who ships the file to a SIEM keeps
  everything they ship, as long as the shipper keeps up with rotation.
  `logrotate`-style tools that follow by name (`tail -F`, Vector, Fluent Bit)
  handle a rename.
- Rollback: the previous release ignores `audit_log_all_requests`, and
  `encoding/json` drops a field it does not know. That release logs every
  request again into a file it never rotates, as it always did, and leaves any
  `.1` in place.
- Not done here: the trace store's compression (it says Zstd but writes Snappy
  in 4 KiB blocks) and one threat row per repeated refusal are the next two
  contributors. They are separate changes.
