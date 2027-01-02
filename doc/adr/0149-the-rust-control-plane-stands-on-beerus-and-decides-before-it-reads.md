# 149. The Rust control plane stands on beerus and decides before it reads

Date: 2027-01-01

## Status

Accepted. `arch` drives: the layout of the Rust gateway. `sec` co-signs,
because the gate in front of the management API is a trust boundary and is
drawn anew. Gateon runs in no production, so nothing here has to read a
session or a database the Go gateway wrote, and a defect of the Go gateway is
corrected in this one.

## Context

The Go control plane grew its guards one at a time, as middlewares around
handlers, with REST and RPC registered apart. Several defects came from that
shape: calls the dashboard makes that no RPC answered, a permission checked on
one protocol and not the other, limits that applied to a path and not to the
call that does the same. It also seeds its database from files whenever a
table is empty, so a deleted object comes back at the next start.

## Decision

**One crate, `rust/gateon`, in layers that only look inwards:** `transport`
(what a client sees), `usecase` (what may happen), `data` (what is kept),
`domain` (rules that need nothing else), and `config`. The messages are
`rust/gateon-proto`, generated from the same `.proto` files, with the JSON the
Go gateway speaks.

**beerus is the frame**, over kinetio and kinetio-http; stormbreaker is the
database. There is no tokio. Each core of the control plane runs its own event
loop. Work that blocks, which is the database and the password hash, runs
whole on a thread made for it and never on a loop.

**An operation is registered once**, with its access rule and the REST path
that means the same call. Both protocols come from that one entry, so neither
can be forgotten and they cannot disagree on who may call. Which paths are
open to strangers is derived from the same rules, not listed a second time.

**The gate decides before a body is read.** Address, name, path, origin,
content type and session are settled on the head of a request. Only then is
its body read, up to 10 MiB for somebody signed in and 64 KiB for anybody
else, for at most 30 seconds without a byte. A stranger cannot make the
gateway hold memory.

**The database leads.** Configured objects are JSON in one table,
`config_objects`, keyed by kind and id, with a copy in memory that traffic
reads. Files seed a new database once; a mark per kind records that it has
happened. A file that cannot be read whole refuses, with its name and the
entry at fault.

**A database that is down is not a new gateway.** Setup stays shut, sign-in
answers 503, and the gateway tries again every five seconds. Strangers are not
told why; the log is.

## Consequences

- A reader of `transport/api.rs` sees the whole management surface.
- "No Go" is not "no C". SQLite is C, compiled in by rusqlite, and aws-lc-rs,
  which does the encryption, is C and assembly behind a Rust interface. Both
  need a C compiler to build and nothing at run time.
- beerus is not on crates.io, so it is pinned by commit.
- YAML configuration files are not read. JSON is what the gateway writes.
- Another node learned of a change when it started. Since
  [ADR 0161](0161-gateways-share-an-address-and-what-they-know-of-clients.md)
  it does within two seconds.

## Alternatives

- **A table and a migration per kind**, as in Go. Fifteen tables that are each
  read whole into memory and never queried by column.
- **Guards as beerus interceptors only.** They run after the body of a unary
  call has been read.
- **SQLite rewritten in Rust.** None is mature enough to hold accounts.
