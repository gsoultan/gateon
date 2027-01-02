# 132. The Rust gateway learns only from what the backend itself took

Date: 2027-01-02

## Status

Accepted. `sec` drives: what is learned was written by strangers. `mem` challenges what is
held. What is learned and who may read it is ADR 0097 and ADR 0103 and stays; this is where
the Rust gateway does something else.

## Context

With `schema_learning` the gateway drafts an OpenAPI document from the requests of a route,
and with `corpus_sample_rate` it keeps one of so many for tuning the firewall. Both rest on
one claim: these are requests that the application takes. The Go gateway makes it by the
status that the client got.

## Decision

**The answer has to be the backend's.** A status from 200 to 399 is not enough. The gateway
answers a browser's question before a request itself, and redirects, and shows a challenge,
and nobody behind it ever saw those requests. An answer that the firewall held back does not
count either.

**The sample does not say who sent a request.** ADR 0097 says so, and the Go gateway keeps
`X-Forwarded-For` and its like as the client sent them. They are left out here, in every
spelling, and a request with a credential in its path is left out whole.

**Each request is kept as the line it is read as**, of at most 4 KiB, so the number of lines
bounds the memory: 2, 8 or 32 MiB by tier.

**A route that is not learned from any more makes room.** At most 64 routes are learned from
at once. Without that, 64 routes that learned once would keep every other one out until the
gateway starts again.

## Consequences

- A route behind a cache learns less: what is answered from what is kept is not learned from
  a second time.
- A request that comes while another one is being learned from is missed, as before. Nobody
  waits for it.
