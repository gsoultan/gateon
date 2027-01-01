# 116. The Rust gateway is held to what the Go one answers

Date: 2027-01-01

## Status

Accepted. `arch` drives: a second language in the repository and the way a
rewrite is judged. `qa` owns the suite and challenges what it cannot see; `sec`
challenges what it records as acceptable. No trust boundary moves, and nothing
that ships changes.

## Context

Gateon is to be rewritten in Rust, on gwaf's Rust engine, with no Go left at
the end. The Go tests cannot judge the result: they call Go functions. What
must not change is what the gateway's clients see, and that was written down
nowhere. It lives in some 120 management routes, as many calls, four kinds of
caller, every middleware, and the way malformed bytes are refused.

A rewrite that is judged by its own new tests inherits every gap in what its
authors remembered.

## Decision

A program in `rust/gateon-conformance` starts a gateway as a process on an
empty directory, talks to it over the network, and knows nothing of what it is
written in. `make conformance` runs it on this tree, and CI requires it.

It makes two kinds of check:

- A **claim** is written by hand and says what has to be true of any gateway:
  a viewer cannot promote themselves, a stored secret is never shown, no sample
  of ordinary traffic is refused at level 1 or 2.
- A **record** is what the Go gateway answers, in `golden/`, one line each.
  Records give the breadth nobody would write by hand. `make conformance-bless`
  rewrites them, and the diff is for a person to read.

Rules it keeps:

- **Nothing skips.** What cannot run fails.
- **What is added has to be recorded.** A route registered in `internal/server`,
  a call in `api.proto` or a middleware in the factory that the suite does not
  know fails it.
- **Its client and its backend are its own**, on blocking sockets. They share
  no code with the HTTP library the Rust gateway will use, which could
  otherwise hide a fault from itself.
- **A record is not an endorsement.** Where the Go gateway is wrong, the record
  says what it does, and correcting it changes a line on purpose.

Where the Rust gateway is right and the Go one wrong, the two cannot share a
record while both are tested. `surface/differences.json` holds the Rust answer
and the reason, one entry for each such line, and an entry that no longer
differs fails. At the switch they become the records. `make conformance-rust`
runs the suites the Rust gateway passes so far, in CI as well.

The Rust gateway goes in the same workspace. It replaces the Go binary when it
passes every claim, and every record it does not match has been changed
deliberately.

## Consequences

- A change to any answer needs a changed record in the same commit. That is a
  cost on ordinary work, and the point.
- CI needs a Rust toolchain. Nothing that ships is built with it yet.
- Error texts are recorded, and some quote Go's own parser. The Rust gateway
  will word those differently, and those lines will be changed when it does.

Not covered, and needed before the switch: HTTP/2, HTTP/3 and gRPC; the
identity-provider, bot-management, GeoIP, WebAssembly and TLS-binding
middlewares; PostgreSQL; ACME; the command line; and behaviour under load.
`make check-compat` covers upgrade and rollback, and learns to take the Rust
binary when there is one.

## Alternatives

- **Port the Go tests.** They test functions the Rust gateway will not have.
- **Run both gateways side by side and compare.** It works only while both
  exist, and it says nothing about which answer is right.
- **Write it in Go.** The suite outlives the Go code, and no Go is to remain.
