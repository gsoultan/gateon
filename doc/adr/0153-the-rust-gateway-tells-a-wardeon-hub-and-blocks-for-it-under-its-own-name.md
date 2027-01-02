# ADR 0153: The Rust gateway tells a Wardeon hub, and blocks for it under its own name

Date: 2027-01-02

## Status

Accepted. `obs` drives; `sec` challenges. It carries ADR 0116 and 0117 over to Rust.

## Context

ADR 0116 and ADR 0117 decided that the gateway sends its findings and incidents
to a Wardeon hub, and that a hub with a key may have addresses blocked here. The
Rust gateway read those settings and did nothing with them. The protocol, the
limits and the rules about who is never blocked carry over. This says what is
different, and why.

## Decision

**Waiting events have a limit in bytes as well.** They are kept as they are
sent, so a call is their bytes behind each other. The tier's number of events
(512, 2,048 or 16,384, or `GATEON_WARDEON_QUEUE_SIZE`, from 16 to 65,535) still
holds, and together they never take more than 16 MiB. By number alone, hostile
requests with long values could have taken some hundred megabytes.

**A URL that is no hub loses nothing.** Go threw a batch away when the answer was
404. A mistyped address, or a proxy in front of a hub that restarts, would lose
events that way, so they are kept and sent once the address is right. Only what
the hub calls malformed, or too large by itself, is let go. An answer of 200
that is no protobuf is no hub either.

**A block is known by the name and the number it was asked under.** Both have
columns of their own. Go kept the number in the text of the reason, and every
gateway on a shared database told its hub of all of them. A hub that heard of a
number it had given to another gateway could have ended that block. Now each
gateway reports and lifts only what was asked of itself.

**More is never blocked for a hub.** In addition to ADR 0117: registries that
backends are found in, backends that were discovered by any kind of discovery
and not by DNS alone, and, for IPv6, anybody whose /64 has a trusted proxy or an
address of `GATEON_MITIGATION_ALLOWLIST` in it, because that is what a block
covers. Names are looked up once for an answer, four at a time and within three
seconds, and not again for each address in it.

**A question to the hub ends with the gateway.** It waits up to five and a half
minutes. It is given up when the gateway stops, when the settings change, and a
second after one of the hub's blocks is over.

## Consequences

- A change of the sender name leaves the blocks of the old name standing until
  their time is over, or until somebody lifts them in the dashboard.
- The Rust gateway blocks at the HTTP layer alone. ADR 0117 also drops packets in
  the kernel, which comes with the eBPF part.
- An address that somebody blocked here for less time gets the hub's longer
  block in its place. When the hub ends that, the address is let in.
