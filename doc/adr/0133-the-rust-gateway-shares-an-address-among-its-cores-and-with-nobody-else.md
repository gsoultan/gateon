# 133. The Rust gateway shares an address among its cores and with nobody else

Date: 2027-01-02

## Status

Accepted. `net` drives; `sec` challenges, for it is about who gets the traffic.

## Context

Each core of the Rust gateway has its own listener at each address, so that a connection
stays on the core that took it. The system allows that with `SO_REUSEPORT`, and it allows it
to every process of the same user. Two gateways on one port therefore both started, and the
kernel gave each of them a part of the connections. Nothing said so. The Go gateway has one
listener, and the second one is refused.

It was found by two comparison suites that ran side by side and had chosen the same port. One
got a page that should have been locked, and the other got 404 for ordinary requests.

## Decision

**The first core that wants an address looks whether anybody is there.** It binds it once
without sharing, which the system refuses when any other socket listens there, and lets go of
it. The listener that is shared comes right after, and the other cores join it. The same goes
for the management API and for datagrams.

An entrypoint that is taken is told of and tried again every five seconds, as before. A
management address that is taken stops the start, as before.

## Consequences

- Between the look and the listener, another gateway that starts in the same instant may still
  get in. The look is for a mistake, and not for an attacker, who would need to be the same
  user on the host already.
- A restart that hands its sockets over to the next process (ADR 0092) takes them over and
  does not bind, so it does not meet this.
- The comparison suites take their ports from a range that is theirs while they run.
