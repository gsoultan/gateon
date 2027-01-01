# 118. The Rust gateway names gwaf's rules and writes none of its own

Date: 2027-01-01

## Status

Accepted. `sec` drives, `arch` challenges.

## Context

The firewall of the Rust gateway is gwaf's Rust port. The dashboard already
lists the built-in rules, stores the operator's and says what each WAF runs,
while the traffic it will judge comes later. Both halves need one answer to
"which rules run here", or the dashboard describes a firewall nobody has.

ADR 0093 settled for the Go gateway that detection belongs to gwaf. ADR 0044
settled that what is shown is what runs.

## Decision

`rust/gateon-waf` holds what the gateway decides about its firewall, and the
control plane and the data plane both take it from there:

1. **The built-in rules** are a table that names gwaf's rules and adds the ID,
   the category, the paranoia level and the status. The eight written out read
   a decision of the gateway or state a site's policy. A name gwaf has not got
   fails a test and stops the gateway, because a listed rule that is not there
   is protection nobody has.
2. **An operator's rule** is compiled by the engine when it is saved. What the
   engine would not run is refused then, with the reason.
3. **The switches** come from one function for the gateway's WAF and one for a
   route's own, which takes from the gateway's whatever it leaves out.

One thing differs from Go. gwaf leaves out a rule that is less sure than the
WAF's paranoia level asks for. Go stores such a rule and the dashboard says it
runs; it never does. Here a rule of level 1 needs a confidence of `high`, of
level 2 `medium` and of level 3 `low`, and is refused otherwise.

gwaf is pinned by commit, and a fix to detection arrives by moving the pin.

## Consequences

- The catalog was compared with the Go
  gateway's field by field: 108 rules, no difference.
- The engine's crates are built into the control plane before any traffic is
  judged by them.
- At most 1,000 operator rules are kept, since each is work for every request.
