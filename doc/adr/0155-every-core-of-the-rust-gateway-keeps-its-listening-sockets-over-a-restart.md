# 155. Every core of the Rust gateway keeps its listening sockets over a restart

Date: 2027-01-02

## Status

Accepted. It carries ADR 0092 over to the Rust gateway and says where that one
differs.

## Context

ADR 0092 keeps the listening sockets in systemd's file-descriptor store while
the gateway restarts, so that a client who comes meanwhile waits and is not
refused. The Go gateway has one socket at each address. The Rust one has one
for each core, all at the same address with `SO_REUSEPORT`, and the kernel
spreads new connections over them. That changes three things: how many sockets
there are, what may happen to one that is left over, and how a socket is told
from another at the same place.

## Decision

**Every core's socket is kept.** With two cores an entrypoint has two sockets
in the store, under names of their own, since systemd drops by name. What waits
in one of them is not visible to another, so keeping all is what loses nobody.

**The 64 places are shared out by address.** The store holds 64 at the most, and
16 cores with five entrypoints have more. Every address gets an equal part, and
at least one: one is enough for a client to find somebody there, and the cores
without one bind beside it when they start. An address beyond the 64th is told
in the log and bound anew at each restart.

**A socket is taken for what it is**: its type, its address, and whether others
may be beside it. One without `SO_REUSEPORT`, as the Go gateway or an HTTP/3
listener has, would keep the other cores away. It is closed, and the address is
bound anew.

**What nobody will listen on is closed before the gateway listens anywhere**,
and not after all entrypoints have started. What is wanted is known then, and
an entrypoint that cannot start yet would otherwise hold this up forever. That
includes the sockets of cores that are no more.

**`GATEON_SOCKET_HANDOFF=false` uses what was passed on once more**, and has
systemd let go of it. systemd reads that a moment later and holds the sockets
open until then: to bind the address in that moment fails, and the gateway
would not start.

**The descriptors are taken by the `listenfd` crate.** To own a descriptor by its
number is unsafe Rust, which this workspace does not allow itself; the crate is
that and nothing else. The protocol towards systemd is written here.

## Consequences

- `rust/gateon/tests/restart.rs` restarts the real binary under load, with a
  stand-in for systemd: no client is refused, and those who come while nobody
  is there are answered. It has not been tried under a real systemd yet.
- A client that was accepted in the last moment before a core stops, and has
  not sent its request yet, gets no answer. kinetio-http 0.2.8 waits for
  requests in flight and not for such a client. That is for kinetio-http to
  change; it is the same without this.
- With fewer cores after a restart than before, what waited in the sockets of
  the cores that are gone is reset.
- The first start of the Rust gateway after the Go one binds its TCP
  addresses anew.
- All else is as ADR 0092 says: what outlives the drain is closed, a stop
  closes the sockets, and Docker and Kubernetes have no store.

## Trust boundary

As in ADR 0092. A descriptor without `LISTEN_PID` is not taken: it may have been
meant for whoever started this process.
