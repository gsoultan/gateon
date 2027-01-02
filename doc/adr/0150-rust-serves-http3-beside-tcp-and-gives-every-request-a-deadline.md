# 150. The Rust gateway serves HTTP/3 beside TCP, and gives every request a deadline

Date: 2027-01-02

## Status

Accepted. `net` drives; `sec` challenges. It carries HTTP/3 entrypoints and the read timeout of an
entrypoint over to Rust. Both need the branch of kinetio-http of ADR 0148.

## Context

An entrypoint that the dashboard shows as HTTP/3 was listened at over TCP only, and one for UDP alone not
at all. While that was added, it showed that `read_timeout_ms` covered the head of a request and not its
body, over any protocol: a client that sent a body a byte at a time kept its place, a connection to the
backend and what the gateway held of it for as long as it liked. Over HTTP/3 kinetio-http had no limit for
the head either, nor for a client that stops reading.

## Decision

**HTTP/3 has its own socket, and neither side waits for the other.** If the UDP port is taken, TCP is served
meanwhile, and the other way round. `Alt-Svc` is sent only while the socket for HTTP/3 is open, to clients
that came over TCP, and instead of what a backend says of its own ports. Headers that the operator sets
come after it, so `Alt-Svc: clear` works.

**One core speaks HTTP/3 for an entrypoint.** The kernel shares datagrams out by the address they come
from, and a client that moves to another network would end up on a core that does not know it. Each
entrypoint is taken by the first core that is free for it.

**It is as strict as TCP.** TLS options, client certificates, the 421 of ADR 0148, and the limits on
connections are the same code and the same counters. `GATEON_H3_MAX_CONCURRENT_STREAMS` is read. Its usual
value is that of HTTP/2: 100, or 250 on the enterprise tier, which Rust now has for HTTP/2 as well.

**A request has to be there, body included, within `read_timeout_ms`** (15 seconds if it is not set), or it
is answered with 408. That does not count against the backend. The limit ends when the backend begins its
answer: from then on the two are in a conversation, as over gRPC and WebSocket, and the limits for streams
hold.

**An address without a host is every address this machine has.** `:443` asked for IPv6 and IPv4 together,
which fails where the kernel has no IPv6, as in many containers. There it now means IPv4.

## Consequences

An upload that takes longer than the read timeout is cut, as in Go. Who expects large uploads over slow
lines sets a longer one.

An entrypoint for HTTP/3 without TLS says in the log that it does not speak HTTP/3, and serves TCP.

## Not done

- On a machine with several addresses, name the address in the entrypoint. Answers from a socket for every
  address leave by the one the kernel picks, and a client that asked another drops them. Browsers then stay
  with TCP.
- All HTTP/3 traffic of an entrypoint has the speed of one core.
