# 136. The Rust gateway counts each request once, where it ends

Date: 2027-01-02

## Status

Accepted. `obs` drives; `perf` challenges.

## Context

`/metrics`, the overview, the funnel of the Security Center and the numbers of a route all say how
many requests there were. In the Go gateway each middleware counts for itself and the funnel is put
together from that, so a request that two of them saw could be in two stages, and one whose client
left was in none. The Rust gateway had these pages, and zeros on them.

## Decision

**A request has one tab, and it is added up when the request is over, however it ends.** The tab
is closed when it goes out of scope, so a client that leaves and a connection that breaks are
counted like all others. What happened on the way, such as the status, the bytes, the reason for a
refusal and whether it was sent again, is only noted on the tab.

**Each ends in exactly one way**: it went on to a backend, it was refused, or the gateway
answered it. The three add up to all of them, and a refusal has one cause. What the funnel shows
by stage is a sum of causes, and what no stage explains is shown as other refusals.

**The counters belong to the route and to the entrypoint, and not to a name that is looked up.**
A route's plan has its counters, and the plan that follows takes them over, so that a change of
the configuration sets nothing to zero. Counting is a few additions without a lock.

**No label has anything in it that a client made.** Labels are routes, services, entrypoints,
methods from a fixed list, statuses, causes and the rules of the firewall. What no route takes is
under `gateon-` and the name of its entrypoint. The findings of the firewall and the countries are
in a table of 4,096 at most.

## Consequences

- The names of the metrics are those of the Go gateway, so dashboards and alerts stay.
- A client that left before it had an answer is counted with status 499 and the reason
  `client_gone`, and not as a refusal or as a failure of the backend.
- A WebSocket is counted as running while it is open. Its duration is the time until it was
  opened, so that an hour of talk is no slow answer.
- A retry is a success when the last answer is one. Passing on the last 503 is a failure.
- `mitigationFunnel` is in the answer from the start, as zeros. The Go gateway left it out until
  there was a request.
- The counters begin at zero when the gateway starts. The busiest paths, hosts, clients and
  countries, the requests of today and their history are not counted yet.
