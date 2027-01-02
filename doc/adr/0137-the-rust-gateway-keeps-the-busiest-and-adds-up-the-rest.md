# 137. The Rust gateway keeps the busiest paths, hosts and clients, and adds up the rest

Date: 2027-01-02

## Status

Accepted. `obs` drives; `mem` and `data` challenge.

## Context

The dashboard shows the busiest paths, hosts, clients and countries, the requests of today and a
history by hour. Whoever sends requests makes up the paths, the hosts and, with IPv6, the
addresses, so a table of them has no natural end. The Go gateway lets go of whichever entries come
up when its table is full, so a flood can push out the busiest path, and the totals shrink with it.

## Decision

**Those that did most stay, and the others are one sum.** When a table is full its lesser half is
added to `(other)`. So the totals are right whatever anybody sends, and one who sends made-up
names gets only names with one request each, which go first. Who fetches a few large files ranks
with who sends many small requests.

**Each core counts for itself** and hands over what it has every five seconds. A request looks up
the lines it is counted on once and holds them until it is over. It takes no lock, and allocates
nothing for a path and a client that are known.

**What no route took is `(no route)`.** Scanners try thousands of paths on hosts of their own
making, and there is nothing behind those.

**One table in the database**, `traffic`, has hosts by the hour and paths by the day, and is
written every 30 seconds in one transaction. Several gateways add to the same rows. An hour or a day
has 4,096 rows at most. What the database does not take waits, for 48 hours at most. Clients and
countries are in memory only: no list of visitors' addresses is stored.

## Consequences

- `log.path_stats_retention_days` says how long they are kept, 7 days when it is not set.
- The history is in hours. The Go gateway's was in half hours, while the dashboard divides each
  value by the seconds of an hour, so it drew half the rate.
- A path is kept without its query, which may hold secrets, and with 256 bytes at most.
- The requests of today are those since midnight in UTC, of all gateways on the database, and a
  restart does not lose them.
- The numbers on the dashboard may be five seconds old. A gateway that is killed loses what came in
  the last 30 seconds from the history; one that is stopped writes it first.
- The countries need a GeoIP database, and addresses it does not know are in none of them.
