# 127. The firewall of the Rust gateway is shared, reads answers whole and never stands open

Date: 2027-01-01

## Status

Accepted. `sec` drives: this is the check everything else relies on. `mem` and `perf`
challenge what its engines and the bodies it holds take on a host with 2 GB.

## Context

The gateway has one firewall for every request and may have another on a route. Each is an
engine of `gwaf`, the Rust one. An engine takes about 20 ms to build and 1.3 to 1.9 MB. A
gateway with a hundred routes that all have a firewall set up alike would need seconds for
every change and almost 200 MB.

In the Go gateway a firewall that cannot be built is left out, and the log says so. Its
redaction works on the pieces of an answer as they pass, so what is split between two
pieces leaves.

## Decision

**Equal settings share one engine.** What an engine is made of is compared, not where it is
set up. After a change, those that are still wanted are kept. A route whose firewall is the
same as the gateway's does not run it a second time.

**A rule the operator saves is in force at once**, as a change to a route is. If the
database is down, the rules from before stay.

**A firewall that is on and cannot be had closes the routes.** They answer 503, and the log
says why. What can be known to be wrong is refused when it is saved.

**An answer is held until it has been looked through**, up to the limit for answers. It is
unpacked if it is packed, and the backend is asked only for what can be unpacked. One that
is longer is judged by its beginning, and the log says so. Streams of events are looked
through event by event. An answer that leaks is refused, sent without the leak, or sent and
written down, as the operator chose. It is never sent without the leak if not all of it
could be read, or if it is what somebody gets who has broken in.

**A body above 64 KB is looked through on another thread**, and 4, 16 or 64 of them at once
by tier, or `GATEON_WAF_MAX_LARGE_BODY_INSPECTIONS`. Who waits for more than 2 s for that gets
503, even where the firewall is set to let through what it cannot judge: otherwise, sending
many large bodies would be the way past it.

**Who is refused is told nothing of the rule.** The log has the rule and the place, not what
was sent.

**Only an attack counts against a client in full.** An odd request counts a tenth of that.
A body that does not fit the OpenAPI document counts nothing: the client may be a version
behind.

**The three recognitions are firewalls with few rules that refuse nothing.** So they find
what the firewall finds, no more and no less.

## Consequences

- All 486 recorded requests of ordinary traffic and attacks get the same verdict at every
  paranoia level as in the Go gateway.
- An answer with leak checks on begins later: when all of it is there. Without them nothing is held.
- A request without an end, such as a gRPC call in both directions, cannot pass a firewall that
  reads bodies. That needs reading by message and is still to do.
- Still to come: messages of WebSockets, the file for the audit log, stored exceptions, learning
  from traffic, and the store of threats.
