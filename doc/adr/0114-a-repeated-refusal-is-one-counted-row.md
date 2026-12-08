# 114. A repeated refusal is one counted row

Date: 2026-12-08

## Status

Accepted. `data` drives: a new column, every count of threats, and the writer
that fills them. `sec` challenges what may fold and what the analysis engine
still sees, `mem` the open rows held in memory, and `api` the field the
dashboard reads. No trust boundary moves.

## Context

Every refusal the gateway records is a `security_threats` row of about a
kilobyte, request headers included, and an `audit_logs` row as large again
(`audit.LogSystem` on the telemetry writer). A client refused because of an
earlier decision is refused again on every retry: a shunned address, a
blocked fingerprint, a reputation score, the WAF's reputation rules, a rate
limit, a geofence, a bot policy. In the measurements behind this change (a
60,000-request flood from one shunned address, standard tier) the two tables
grew by about 1.95 KB per request with no cap, so they grew at the rate of
the flood and said nothing new after the first row.

None of those refusals is evidence. `HeldAgainstSource` is false for every
refusal of an earlier decision (ADR 0055, 0059), and `AttackEvidenceWeight`
is zero for those and for every policy refusal, so the analysis engine and
the fingerprint block already skip them. They are kept for the operator, who
needs to know that the refusals happened, how many there were, and when.

## Decision

**A refusal repeated inside a window folds into the row of its first
occurrence.** `security_threats.hits` (migration 74, default 1) says how many
requests a row stands for. The telemetry writer keeps the rows open to
repeats in `internal/telemetry/threatfold`: the first refusal of a kind opens
a row and is stored and audited as before; a repeat inside the window
raises a counter and is neither stored nor audited; each flush adds the
counters to their rows with one `UPDATE` per open row, and closes the rows
whose window has ended. Counts are never dropped, only folded.

- **What folds.** A refusal (`RefusedWhenRecorded`) whose evidence weight is
  zero, and whose type repeats an earlier decision or applies a policy. Two
  refusals are the same one when their type, source address, fingerprint,
  route and action match. Each WAF finding and each detection keeps its own
  row, so nothing the analysis engine or a block decision reads is folded
  away; that engine reads the latest thousand rows, and a flood of refusals
  no longer pushes the findings out of them.
- **Everything else is per request still.** Counters, Prometheus metrics,
  alerting, the live stream, reputation and escalation run for every refusal
  before it is folded.
- **Every count sums hits.** Active and mitigated today, the WAF block
  counter restored at start, top sources, types and countries, the attack
  trend, the dashboard's total and the advisory insight. The paged Threat
  Explorer counts rows, since it pages rows, and shows each row's hits as
  the anomaly's existing `occurrences`.
- **Bounds.** The window and the open rows are per tier: 300 s and 1,024
  rows on minimal, 60 s and 4,096 on standard, 60 s and 16,384 on
  enterprise, overridden by `GATEON_THREAT_FOLD_WINDOW_SECONDS` (0 turns
  folding off) and `GATEON_THREAT_FOLD_MAX_OPEN`. A refusal that finds the
  open rows full is a row of its own: the bound costs disk, never a count.
- **A dropped threat is counted.** The writer's intake drops a threat rather
  than make a request wait; `gateon_threats_dropped_total` now says so.

## Consequences

A flood from one address is one row and one audit entry per window, about
1,440 a day at a 60 s window, whatever the request rate.

A folded row keeps its first request's time, URI and headers. The trend
places all its hits in the first one's bucket, which is at most one window
early; the detail view shows the first request, not the last.

Repeats counted since the last flush are lost if the process dies before the
next one, up to one flush interval of them, as queued threats already were.

After a rollback to v1.3.8, which does not read `hits`, a folded row counts
as one request. Rows that release writes get the default of 1. Nothing fails
to start; only counts taken from folded rows read low.
