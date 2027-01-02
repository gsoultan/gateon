# 144. The Rust gateway looks back at what the firewall let through

Date: 2027-01-02

## Status

Accepted. `sec` drives; `perf` and `mem` challenge. It carries ADR 0104 and ADR 0107 over to Rust.

## Context

Two things were in the Go gateway and not in the Rust one. It reports the request that got through
after many refused attempts in the same place, and it can ask a worker on another host about requests
that the firewall let through. In the Rust gateway `advisory_review` was saved and did nothing.

## Decision

Both happen when the request has been answered, and neither refuses anything. The limits, the
variables and the exchange with the worker are those of ADR 0104 and ADR 0107. What is different:

**An attempt is told from another by what was asked and what the firewall found in it.** The Go
gateway went by the text of its finding, which can be the same for different attacks. The same request
sent again is no other attempt, and neither is one refused over its size, its form or the client's
reputation: none of those is a search.

**Clients are followed by what one of them can hold**, which is a /64 in IPv6, or a search could go on
from another address each time.

**A request from a client that is not searching reads one number and nothing else.** Only the few that
share that number with one that is take a lock.

**A route that asks the worker is always inspected on its own**, also where its settings are those of
the gateway's firewall. That one asks nobody, so what it noticed would be lost.

**A worker that must not be asked is said in the log once**, and its address is not in the message, for
there may be a password in it.

**`X-Gateon-Fingerprint` goes to the backend** beside `X-Gateon-Reputation`, as in Go. The two headers
about address lists do not: the Rust gateway turns such clients away before the firewall. A client that
sends them itself has them removed.

## Consequences

- A finding of a search is `waf_evasion_suspected`, and the worker's is `waf_advisory`, as before. The
  first is held against nobody. The second is only with `GATEON_WAF_ADVISORY_MODE=reputation`.
- The Rust binary has no `advisory-worker` command yet. It comes with the other commands. Until then
  the worker of the Go binary, or any that answers `POST /v1/advise`, can be asked.
- Messages of a `WebSocket` are neither counted as attempts nor sent to the worker.
