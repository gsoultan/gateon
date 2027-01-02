# 139. In Rust, the gateway keeps the last good copy of every IP list

Date: 2027-01-02

## Status

Accepted. `sec` drives; `mem` challenges. The Rust form of the IP reputation feeds.

## Context

An operator can name lists of addresses that are turned away. A list is somebody else's file: it can
be missing, be an error page, name half of the Internet, or name this network's own addresses. Each
of these has to end in a gateway that still serves its users.

## Decision

**What is fetched replaces a list only when it reads as one.** An answer with no address in it, such
as an error page with status 200, is a failure. The last good copy stays in force and the list is
tried again after 10 minutes instead of after `update_interval_hours`.

**The lists have a ceiling.** 250 thousand entries and 8 MB, 1 million and 32 MB, or 4 million and
128 MB by profile (`GATEON_IP_FEED_MAX_ENTRIES`, `GATEON_IP_FEED_MAX_MB`). No single entry may be
wider than a /8 of IPv4 or a /32 of IPv6, and all lists together may not have more than a quarter of
IPv4 (`GATEON_IP_FEED_COVERAGE_V4`, `GATEON_IP_FEED_COVERAGE_V6`). What is left out is logged and
counted in `gateon_ip_feed_entries_refused_total`.

**Some are never on a list**: loopback, private, link-local and carrier-grade NAT addresses, and
whoever the operator never blocks.

**A lookup is a binary search in one sorted table** of ranges, with an index by the first half of the
address for large ones. It allocates nothing. It comes before the route's middlewares, and a CORS
preflight is no way around it.

**`block_threshold` is compared with 100**, which is how sure a list is. Above 100 the lists are
fetched, counted and not acted on.

## Consequences

- A list larger than the limit in megabytes is refused whole. The Go gateway keeps its beginning,
  and which addresses those are is chance.
- Comments after `;` and columns after the address are understood, which the Go gateway skips as
  unreadable. So a list can have more entries in force than before.
- Right after a start no list is in force until it was fetched. Nothing is kept on disk.
