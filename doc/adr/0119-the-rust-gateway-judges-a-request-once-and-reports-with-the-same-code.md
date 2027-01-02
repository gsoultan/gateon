# 119. The Rust gateway judges a request once, and reports with the same code

Date: 2027-01-01

## Status

Accepted. `arch` drives, `sec` challenges.

## Context

The dashboard explains the gateway: which routes cannot serve, which are never
reached, what a browser would be told, how much is protected. In the Go
gateway several of these were a second derivation beside the one that carries
traffic, and disagreed with it (ADR 0044, 0048). The Rust control plane is
written before its data plane, so the explanation comes first and the traffic
has to follow it.

## Decision

1. **CORS is one function**, `Cors::judge` in `domain/policy/cross.rs`. The
   checker calls it today and the data plane answers browsers with it. A `*`
   in an origin stands for a part of a host only. A browser's list of headers
   is compared in any order and case.
2. **The order of routes is one function**, `routing::in_order`, and whether a
   rule takes all of another's requests is decided on the parsed rule
   (`Rule::covers`). It says yes only when that is certain, and gives up after
   a fixed number of steps, because rules can be written to make it slow.
3. **A route goes without none of its middlewares.** One that is missing or
   cannot do its work makes the route refuse its requests, whatever kind it
   is. Go lets a route serve without one it counts as cosmetic. What is saved
   is checked when it is saved, so this is for what was lost afterwards: a
   secret's variable, a Redis, a service. The data plane has to do what
   `Control::study` says.
4. **The objects are looked through once** for each state they are in, not
   once for each dashboard that watches.
5. **The score reads settings only** (ADR 0048), with the switches that
   `gateon-waf` gives the firewall itself.

## Consequences

- A route without a service, or whose entrypoints are all gone, is listed as a
  problem. Go listed neither.
- Two routes of one priority no longer count as hidden by one another when the
  longer rule is tried first, which Go reported.
- Entrypoints say that they are not listening until there is a data plane.
- The gateway opens a connection to 1.1.1.1 once a minute, and sends nothing,
  to say whether the Internet can be reached.
