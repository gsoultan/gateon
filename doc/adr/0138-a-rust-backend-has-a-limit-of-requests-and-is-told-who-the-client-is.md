# 138. In Rust, a backend has a limit of requests at once, and may be told who the client is

Date: 2027-01-02

## Status

Accepted. `net` drives; `sec` and `conc` challenge. The Rust form of the backend cap of ADR 0100.

## Context

Without a limit, whoever can open many streams makes the gateway open as many connections to a
backend. And a backend that reads the PROXY protocol refuses connections that do not begin with it,
so a target with `proxy_protocol_enabled` could not be reached at all by the Rust gateway.

## Decision

**One backend works on 256, 1,024 or 8,192 requests at once**, by profile, counted over all cores.
`GATEON_BACKEND_MAX_INFLIGHT` overrides it and 0 turns it off. Another request waits for
`GATEON_BACKEND_QUEUE_TIMEOUT` (2 s), first come first served, and then gets 503 with
`Retry-After: 1`. Neither the balancer, the circuit breaker nor a `retry` holds that against the
backend. While nobody waits, no lock is taken and nothing is allocated.

**A WebSocket is counted until the backend agreed to it.** The Go gateway does not count a request
that asks for an upgrade, and a client can ask for one on every request.

**The PROXY header comes first, before TLS**, in version 1 or 2, with the client as the gateway's
trusted proxies name it. Such a connection carries one request, because the next may be another
client's. Where the two addresses are of different families both are written as IPv6, which strict
readers insist on. Over HTTP/2 one connection carries many clients, so nobody is named there and the
gateway says so in its log.

**Health checks begin with the header too**, as `UNKNOWN` or `LOCAL`. Without it a backend that
insists on the header fails every check and gets no requests; the Go gateway leaves it out.

**TCP services follow the target's version.** `l4_proxy_protocol` alone means version 1, as before.

## Consequences

- A backend that serves more than the limit at once needs a higher `GATEON_BACKEND_MAX_INFLIGHT`.
- Requests refused here are counted as `backend_max_inflight`, and among `max_connections` in the
  limit statistics, as before.
- The destination in the header of an HTTP request is the backend's address, as in Go: the gateway
  does not learn from its HTTP server which address the client connected to.
