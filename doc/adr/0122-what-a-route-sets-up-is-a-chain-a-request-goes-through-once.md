# 122. What a route sets up is a chain a request goes through once

Date: 2027-01-01

## Status

Accepted. `perf` drives: every request with a middleware takes this path. `sec`
challenges what a kept or repeated answer could get past.

## Context

In the Go gateway each middleware is a handler that wraps the next one. Every
one that looks at the answer brings a response writer of its own, so a route
with six of them passes each piece of a body through six wrappers, and what one
of them may assume about the others depends on where the operator put it. The
cache was one such wrapper: put outside a sign-in, it gave one user's answer to
another.

## Decision

**A request goes through its route's middlewares in order, and each either
lets it on or says what it is answered.** That is one function with one match
in `transport/traffic/chain.rs`. What a middleware still has to do with the
answer it leaves in a list, which `outlet.rs` goes through once, from the last
to the first, when the head of the answer is there. A refusal goes out through
what the request had passed until then, and no further.

**The answer's body passes a list of filters, each changing the piece in
place.** Where nothing changes the body there are none, and the piece goes from
the backend's connection to the client's as it is. Where one changes a body
whose length was known, up to 64 KiB are held to say the new length; beyond
that it is sent as it comes.

**The cache and the retries are always next to the backend**, wherever they
stand in the list. What is kept is the backend's answer, so every guard of the
route and every change to its answers happens to a kept one as well. A route
that asks who somebody is keeps only what its backend calls `public`.

**What is remembered of earlier requests belongs to a route and a middleware,
not to a build of the chain** (`usecase/link`). Saving another route leaves the
allowances, the open circuits and the cache as they were. All cores share one
memory, so a limit is the gateway's and not that of a core.

**A middleware that cannot do its work yet refuses the request with 503.** It is
never left out, since it may be what guards the route.

## Consequences

- Every container has a bound: 64 MiB of kept answers for each cache at most,
  a fixed table of clients for each limit, 1 MiB of a request that may be sent
  again, and a number of Brotli encoders by tier
  (`GATEON_COMPRESS_MAX_BROTLI_ENCODERS`: 8, 32, 128). When those are taken,
  an answer is compressed with gzip.
- What the gateway refuses itself, and what comes from the cache, tells the
  circuit breaker nothing.
- Only requests that may be repeated are, and only when their body is held.
- `Retry-After` is the time until there is room, where Go always said one
  second.
- A route without CORS settings answers as ADR 0015 says. The same code
  judges pages of other sites here and in the dashboard's CORS check.
- Limits and caches shared through Redis answer 503 until the Rust gateway
  speaks to Redis.

## Related

- ADR 0015, ADR 0121.
- `rust/gateon-conformance/surface/differences.json` has each answer that
  differs from Go's, with the reason.
