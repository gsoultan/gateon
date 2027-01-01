# 125. What bodies hold is looked at within one limit in the Rust gateway

Date: 2027-01-01

## Status

Accepted. `sec` drives: uploads, GraphQL queries and JSON bodies are what
attackers write. `mem` challenges what it takes to hold them.

## Context

Three middlewares have to see a whole body before it goes on: `file_security`,
`graphql_firewall` and `schema_validation`. The Go gateway bounds each by itself,
and counts requests, so a few clients that send slowly keep everybody's uploads
out. Its checks also had gaps and false alarms, found while they were read for
this port:

- a blocked type `application/x-msdownload` never matched, so `.exe` files passed;
- four bytes of a JPEG could look like a program, so large pictures were refused;
- `rsync -e`, a Python program with a socket and `Out-File -Encoding` counted as
  malware;
- `__typename`, which most GraphQL clients add to everything, was introspection;
- a query in the body of a `PUT`, or in a form, was not looked at.

## Decision

**All held bodies share one amount of memory**, `usecase/holding.rs`: as many
bytes as the largest upload times the scans at once, 32 MB on the minimal tier and
256 MB on the standard one. Bytes are counted as they come and not as they are
announced. The first 64 KB of a body are free, so small requests get through while
large ones fill the rest. Who finds no room gets a 503 with `Retry-After`.

**What takes longer leaves the core.** Above 64 KB a body is looked through on
another thread, in turns.

**A file is what is in it.** Its name and its stated type only add reasons to
refuse it. A program is recognised by enough of its header that chance is no
explanation. A signature asks for what makes a text harmful, not for what it
mentions: a PHP shell needs a PHP tag.

**A file nobody could scan is not clean.** `ClamAV` has to answer exactly
`stream: OK`. Everything else is a 503, unless the route says `fail_open`.

**GraphQL is read once, without a tree.** Each operation and fragment is added up
while it is read. Fragments are counted once however often they are spread, so a
few lines cannot be billions of steps. Depth is the depth of fields; an inline
fragment adds none. Only one operation of a document runs, so the most expensive
one counts; of several queries in one request all run, so they are added.

**JSON Schema is our own, 2020-12 with the older spellings.** There is no small
crate for it that bounds its work. References stay within the schema. Work is
counted in steps that grow with the body, so that a schema that refers to itself
cannot make one without end. `format` is a note, as the standard says. A schema
that cannot be used is refused when it is saved.

**JSON that says one thing twice is refused**, also when the names differ only in
capitals: two readers would see different requests.

## Consequences

- A refused body is described by the first thing that is wrong with it and where.
  The Go gateway listed all of them, with placeholders left in the text.
- Patterns that look ahead or back cannot be used. They need an engine that can
  take exponential time.
