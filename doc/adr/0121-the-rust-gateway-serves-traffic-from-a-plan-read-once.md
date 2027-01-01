# 121. The Rust gateway serves traffic from a plan that is read once

Date: 2027-01-01

## Status

Accepted. `perf` drives: this is the request path. `sec` challenges every
place where a request is read differently from the Go gateway, and `net` the
limits. The management side is ADR-0120's; the middlewares follow in later
changes, and a route that uses one that is not there yet answers 503.

## Context

The Go gateway builds a chain of handlers for each route and looks its parts up
under locks and caches while requests pass. Several of its defects came from
there: a setting read in one place and not in the other, a request smuggled
because framing headers were treated as ordinary ones, a path that the route
and the backend read differently.

The Rust gateway runs one thread for each core on kinetio, without tokio. What
a core owns needs no lock.

## Decision

- **A plan.** Routes, services, middlewares and certificates are read together
  into one immutable `Plan` after each change, and every core looks at a
  counter to see whether its plan is current. A change is in force once it has
  been answered. A backend outlives the plan it came from, with its health,
  its counters and its connections.
- **Fail closed.** A route whose middleware cannot be read is not served
  without it: it answers 503, and the log says why. A TCP or UDP route accepts
  only `ipfilter`, because nothing else can be judged there; any other
  middleware on it turns everybody away.
- **One reading of a path.** Steps are walked and escapes read before a route
  is chosen, and the backend gets what was judged. What servers read
  differently (`..;`, a backslash) is refused. `/admin;x=1` belongs to the
  route of `/admin`, because Java's servers serve it so.
- **The gateway alone writes what ends a message.** `Content-Length` and
  `Transfer-Encoding` are written in one place, from what was read. A client
  that names them in `Connection` cannot have them left out.
- **A backend that cannot be reached is not the end.** The request goes to
  another one as long as none has been asked anything. It is repeated after
  that only when a kept connection was closed under it, and only for methods
  that may be repeated.
- **Every connection has a bound.** Connections for each entrypoint and each
  client (an IPv6 /64 counts as one), kept connections for each backend, the
  clients of a UDP service, the length of heads and bodies, and how long
  anything may stay silent.

New variables: `GATEON_WORKERS` (cores used, default all),
`GATEON_STREAM_IDLE_TIMEOUT` (default 5m), `GATEON_L4_IDLE_TIMEOUT` (default
1h, for TCP connections on which nobody says anything; `0` for no bound).

## Consequences

- The suites `proxy` and `wire` hold for both gateways. Where the Rust one is
  meant to answer otherwise, `surface/differences.json` has the answer and the
  reason.
- kinetio-http does not show the client's TLS greeting yet. Until it does there
  is no JA4 fingerprint, a TLS setting of a route cannot be applied, and its
  hosts are refused rather than served with weaker settings. Plaintext on a TLS
  port is closed without a word.
- HTTP/3 entrypoints, and HTTP/2 and HTTP/3 to backends, are not served yet.
- TCP keepalive cannot be set through kinetio, so a peer that vanished is
  noticed by the idle bound.
