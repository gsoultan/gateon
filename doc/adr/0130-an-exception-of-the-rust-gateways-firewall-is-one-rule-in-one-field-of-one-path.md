# 130. An exception of the Rust gateway's firewall is one rule in one field of one path

Date: 2027-01-02

## Status

Accepted. `sec` drives: every exception is a hole. `ux` challenges whether one click is
enough to get a wrongly refused request through.

## Context

The dashboard offers to take a finding for a false positive. In the Go gateway that switches
the rules off for everything at that path: a comment field that takes SQL examples opens the
search field beside it. The path and the field are what the sender chose.

## Decision

**An exception names a rule, a path and a field.** The same rule looks at every other field
of that path, and every other rule looks at that field.

**The fields are told when the request is refused**, since the request is gone afterwards.
The engine ends with the first rule that refuses, which reads the address as a whole before
the fields in it. So the query's fields with anything but letters, digits, dots and dashes
in them are told as well, or the next request would be refused for the field.

**A path that ends with a star gets none.** In the engine it stands for all paths that begin
like it, and a stranger could have an operator click the whole site open. A path that may
hold a credential gets none either: it is not kept.

**An exception is in force at once**, in the database, and for every firewall. What the
client did before is forgiven with it. There are at most 1,000.

**A site is let in only by its own name**: `http` or `https`, one host, no list, no star, and
not `null`, which any sandboxed page is.

**Who may not change rules or middlewares may not do so by a fix.**

## Consequences

- A wrongly refused request with an attack-like text in two places may need two clicks.
- A finding that stands for many clients, because there was no room for each, has no place
  and gets no exception. The next one of a single client does.
- The API has no list of exceptions, and had none in the Go gateway. They are in the table
  `waf_exceptions`, each with who said so about which finding. The dashboard should show them.
