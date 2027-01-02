# 147. The Rust gateway tells a collector and the dashboard of incidents

Date: 2027-01-02

## Status

Accepted. `sec` drives; `mem` challenges. It carries the correlation engine and the SIEM export of the Go
gateway over to Rust, and ADR 0055 with them.

## Context

The dashboard's list of incidents and its list of reputations were always empty in Rust, and the
`GATEON_SIEM_*` variables did nothing.

## Decision

**Findings about one address within five minutes are an incident** once they stand for three requests. An
IPv6 address stands for its /64. This is unlike Go in four ways:

- It is the address and not the fingerprint with its network. What the Rust gateway has of a fingerprint
  is made of headers, which whoever attacks can change with each request.
- Limits, countries, bots and refused origins alone are no incident, however often they happen. At
  least one finding has to be of something that the client did.
- What was only written down is not held against anybody: a rule that refused nothing may be wrong.
  A trap and a suspected way around the firewall count either way.
- An incident that goes on is one incident, told again each minute under the same name. In Go it was a
  new one each time.

It works on the smallest tier too, where Go turned it off. 500, 2,000 or 10,000 addresses are followed,
by tier, with 16, 32 or 64 findings each. When there is no room, those who have done the least go first.

**The events go out as in Go:** JSON, CEF or syslog, over HTTP, TCP or UDP, and now also TLS. Incidents
are sent, and every finding with `GATEON_SIEM_RAW_THREATS`. Differences:

- An event waits while the collector is away, and is let go only when it is refused. Go lost it at the
  first failure. The queue has an end, and what there was no room for is counted.
- A token, or an address with a query in it, is not sent over plain HTTP but to this host.
- What cannot be understood stops the start.
- CEF names the vendor `Gateon`; Go said `JetBrains`.

**A reputation is an address, with what it did last.** Those that nobody has anything against are not in
the list.

## Consequences

- Nothing is added to the way of a request: all of it happens when findings are written down.
- The same finding in more requests is noticed up to ten seconds later, as its count is.
- An incident has no consequence of its own. What a client does already counts against it request by
  request, and a second penalty for the same requests would be one too many. `GATEON_MITIGATION_ENABLED`
  and `GATEON_MITIGATION_AUTO_SHUN` are therefore still named as unread.
- Incidents are in memory. A restart forgets them, and the findings they are made of stay.
- The export to a Wardeon hub (ADR 0116) is still to come.
