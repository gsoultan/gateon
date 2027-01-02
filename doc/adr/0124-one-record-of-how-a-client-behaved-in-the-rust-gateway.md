# 124. The Rust gateway keeps one record of how a client behaved

Date: 2027-01-01

## Status

Accepted. `sec` drives: traps, challenges and bans decide who gets in. `mem`
challenges what is remembered of clients an attacker can invent.

## Context

In the Go gateway a trap blocks an address in the database, the tarpit and the
proof of work read a reputation from Redis, and a spoofed crawler is counted in a
third place. What one learned the others did not know. The settings for a tarpit,
a proof of work, entropy and deception on the whole gateway could be saved on the
dashboard, and nothing read them.

## Decision

**How clients behaved is one table in memory, `usecase/conduct.rs`.** A fault
adds to a threat score from 0 to 100, which wears off. A trap turns a client away
for 15 minutes, then for an hour, six hours and a day. An IPv6 client is its /64.

**The table is bounded**: 65,536 clients, under 8 MB. When a part is full, those
go first that are no threat, then the least of them; who is turned away stays the
longest. Nothing of it is written to a database, so an attack costs no writes. A
restart forgives.

**This host, and whoever `GATEON_MITIGATION_ALLOWLIST` names, is never turned
away.** Nor is somebody whose browser another site's page sent to a trap as an
image or a script: otherwise any page could lock its readers out.

**The gateway's settings become middlewares.** A tarpit, a proof of work or an
entropy limit in `security_advanced` is the middleware of that kind before every
HTTP route's own, so there is one implementation and a saved setting does
something. What could not be put in force is refused when it is saved. Traps are
checked before a route is chosen, and before the dashboard answers.

**What a browser worked for is signed, not stored.** Questions and passes carry
an HMAC over their time, the browser's name and the client, so an attacker who
asks for a million questions costs no memory. Without a secret of the operator's
it is one of this process, and passes end with it.

**A lure goes to the end of a page, never into it.** The Go gateway puts it
before the first `</body>`, which can be a text in a script. The body is passed on
as it comes and is not held.

**Entropy is measured while a body passes, and only reported.** It is a number
about a body that says to be a text. Nothing is refused over it, and nothing is
held against the client, because a good deal of honest data is as even as noise.

## Consequences

- Bans are of one node. Sharing them comes with the threat store.
- The browser integrity check asks for `Sec-Fetch-*` only over TLS, since
  browsers do not send it otherwise. In the Go gateway it refuses every browser on
  a plain entrypoint.
- At most 32 clients per core are kept busy with nonsense, each for four
  minutes. Who comes after that gets a plain refusal.
