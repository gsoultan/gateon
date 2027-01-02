# 162. A setting that nothing reads is read, or gone

Date: 2027-01-02

## Status

Accepted

## Context

Before the Rust gateway takes the place of the Go one, every setting has to do
what the dashboard says. Searching for names was not enough to find those that
do not: `enabled` is in twenty messages. So every field of the generated types
was marked as deprecated, and the compiler listed each place that uses one.
What it did not list, or only where it is written, does nothing.

## Decision

**These do something now:**

- *Stream mode* of a route. An answer that is no stream has to be out within
  the write timeout of its entrypoint. Before, no answer had an end.
- *Connection pool.* `max_idle_conns` closes the connection that waited
  longest when another one is to be kept.
- *Debugger.* A trace has up to 64 KiB of both bodies, without credentials.
  Of what is no text only the size is told.
- *Client certificates by host or header.* They were saved and never shown to
  a backend. A header that chooses one is taken from the client's request:
  only a middleware may say who the gateway is.

**These are gone from the dashboard**, for they changed nothing:

- "Enable TLS" for the whole gateway. Each entrypoint has its own switch. In
  Go this one, when off, made entrypoints with TLS answer without it.
- "Enable Role-Based Access Control". The management API always asks for a
  sign-in.
- "Load custom rules from disk". Neither gateway ever read such files.

**A stored firewall setting that does nothing says so** in the diagnostics:
`custom_directives`, `auto_update_rules` and `dos_protection`.

**A retired variable says why** at the start (`config/retired.rs`). They are
those that steered Go's garbage collector and profiler, caches and pools that
this gateway does not have, and limits that it keeps by itself. A variable
nobody knows is told apart, because it is probably misspelt.

## Consequences

- A download that takes longer than the write timeout (15 seconds if nobody
  says) is cut, unless the route says that its answers are streams. Go did the
  same.
- `GATEON_ACME_ENABLED=true` stands at every start: a file cannot say "no"
  apart from saying nothing.
- `advisory_sample_rate` of 0 on a firewall means none, also where
  `GATEON_WAF_ADVISORY_SAMPLE_RATE` says otherwise.
