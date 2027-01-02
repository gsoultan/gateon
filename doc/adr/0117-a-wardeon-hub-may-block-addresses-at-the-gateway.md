# 117. A Wardeon hub may block addresses at the gateway, if the gateway asks it

Date: 2027-01-01

## Status

Proposed. `sec` drives: who may have an address refused changes, so a trust
boundary moves and `arch` co-signs. `net` challenges whom a wrong block cuts
off, `conc` the call that stays open, `data` the writes to the block list, and
`ux` the switch.

## Context

A Wardeon hub sees what no single host does: the same address failing to sign
in on one machine, probing another and setting off the WAF here. Since its
ADR 0024 a person at the hub, or one of its playbooks, can have an address
blocked on the hosts of its agents. The place where a web client is best
refused is the gateway in front of all of them, and the gateway has all it
takes: a block list (`ip_mitigations`) that every entrypoint and route obeys,
that reaches open sessions (ADR 0036) and the kernel, that ends by itself and
that the dashboard shows.

What was missing is the way from one to the other. The two are often on one
host and often not; the gateway may be behind a firewall that lets nobody in.

## Decision

1. **The gateway asks; nobody tells it.** It calls
   `wardeon.v1.ResponseService/TakeActions` as an agent does, and the hub
   answers when it wants something, or after at most five minutes. No API of
   the gateway gets a second door, no credential of the gateway is stored at
   the hub, and a hub cannot reach a gateway that was not told to ask. The
   proto is a copy, as in ADR 0116.
2. **Off until someone turns it on.** `WardeonConfig.may_block` defaults to
   false, is part of the section only an administrator saves (ADR 0116), and
   needs a token: without one the hub cannot know who is asking, and anyone
   could take another's actions. It applies on save.
3. **The block list is the only state.** A block is a row of `ip_mitigations`
   whose reason says it was the hub's, with the number of the action. What
   stands is read from there at every call, so a restart, a second gateway on
   the same database, an operator lifting a block and a block running out all
   end in the same answer to the hub. No table, no migration, no file: an
   older release reads the rows as the bounded blocks they are.
4. **It gives way to people.** A block that holds as long or longer already is
   left alone and the hub is told so; ending an action ends only the row with
   that action's number. Both are one conditional statement, not a read and
   then a write.
5. **Whom the gateway needs is never blocked.** Besides what the block list
   itself exempts (the allowlist, its own addresses), the hub is refused the
   trusted proxies, the host's addresses and name servers, and every host the
   configuration names: the hub, Redis, PostgreSQL and the service targets.
   Names are resolved when asked, in bounded time. For IPv6 the comparison is
   by /64, as the block is. The refusal goes back to the hub in words, where a
   failed action raises an alert.
6. **A hub that was taken over can do bounded harm.** One kind of action, one
   address at a time, at most 31 days, at most 64 of an answer and 2,000
   standing. It cannot lift an operator's block, read anything, or block a
   dependency. Everything it did is in the audit log and ends by itself.
7. **Nothing on the request path changes.** The request path reads the block
   list it read before. The asking is one goroutine, supervised and stopped by
   the root context; the call has a deadline, a failed one backs off from a
   second to thirty, and an answer that asking again will not change (a wrong
   key, a second gateway with the same name, an older hub) is tried once a
   minute.

## Consequences

- A gateway with the switch on holds one idle call to the hub. One with it off
  holds nothing.
- An operator's release is told at the next call, so the hub may show the
  block for up to five minutes more.
- The package is `internal/security/wardeon` for the talk with the hub and
  `internal/security/wardeon/blocklist` for what it may do here, so the first
  knows nothing of the gateway's stores.
- An older release drops `may_block` if it saves the global configuration, and
  so turns this off. Blocks that stand keep their end.

## Not done

- The gateway's default route is not protected by name; its address belongs on
  the allowlist if a hub might name it.
- Backends found by Consul or Kubernetes discovery are not looked up. They
  belong on the allowlist for the same reason.
- Networks. One address (one /64) at a time.
