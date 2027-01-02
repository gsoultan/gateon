# 161. Gateways share an address, and what they know of clients

Date: 2027-01-02

## Status

Accepted

## Context

High availability has two halves in the settings: a virtual address that moves
to another gateway when one dies, and gossip between gateways. The Rust
gateway had neither. Go did the first by running `ip addr`, which the image
does not have. Plain VRRP trusts any packet, so one from anybody on the
network could take the address (ADR 0009).

## Decision

**The election goes as in VRRP, with a proof** (`domain/election.rs`). The
holder says so every second, and when three are missed the next one takes
over. Each word carries an HMAC made with the shared password, a time and who
says it; what is older, repeated or more than ten seconds off does not count.
The password needs 16 characters or more, because it is all they know each
other by. It is not VRRP on the wire and does not mix with other programs.

**The address is lent to the gateway by the kernel for a few seconds**
(`data/shared_address.rs`). It is set through rtnetlink with a lifetime of
three words and renewed while the gateway lives. A gateway that is killed
loses it without doing anything, before another takes it.

**Who takes it tells the network** by ARP or neighbour advertisements, and
again with every word.

**What one gateway knows of a client, all know** (`usecase/gossip.rs`): how
bad its reputation is, until when it is turned away, and that it was forgiven.
Everything is encrypted with a key made of the same password. What is told is
how somebody stands and not what they did, and the worse of two counts, so it
does no harm to hear it again. Everything is said three times and nothing is
acknowledged. An address that a gateway never turns away is not turned away
for another one either.

**What differs between the gateways comes from the environment**:
`GATEON_HA_INTERFACE` and `GATEON_HA_PRIORITY`, so that two can have the same
`global.json`.

**A change at one gateway reaches the others within two seconds.** ADR 0149
left this open. Every change of a route, service, middleware, entrypoint,
firewall rule or exception changes a mark in the database in the same
transaction, and each gateway looks at that mark. This needs one PostgreSQL
database for all. The settings pages belong to each gateway, and the
dashboard says so.

## Consequences

- `make check-shared-address` runs two gateways in network namespaces, kills
  and stops the holder under a client, and is part of CI. Here the address
  was back 4.1 seconds after a kill and 1.2 after a clean stop.
- The shared address needs `CAP_NET_ADMIN` and `CAP_NET_RAW`. The drop-in
  `packaging/ebpf-ha.conf` grants both.
- Clouds do not let an address move by ARP. There it takes their own load
  balancer, and only gossip is of use.
- The address moves, connections do not: a client has to connect again.
- Who holds the address is in the log and not yet on the dashboard.
