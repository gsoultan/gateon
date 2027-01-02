# 128. The Rust gateway keeps one record for what a client does again and again

Date: 2027-01-02

## Status

Accepted. `sec` drives: an operator decides by these records whom to block. `mem` and `data`
challenge what an attacker can make the gateway hold in memory and write to its database.

## Context

The security pages of the dashboard show what the gateway found: what it was, in which
request, from where, and what was done. Everybody who is turned away is a finding, and
whoever attacks sends thousands of requests a second. Each finding is made by a stranger,
and has text in it that the stranger wrote.

## Decision

**Findings alike are one record with a count.** Alike are those of the same kind, rules,
route, client and outcome within a minute. What the request held is taken from the first.
So a scanner that is turned away ten thousand times is one line that says so, and the
request that is turned away costs a look into a table and no row.

**Nothing waits for the database.** The request only puts its finding into memory. A job
writes them every second, and counts every ten.

**There is room for so many and no more**: 1,024, 4,096 or 8,192 open records by tier. When
the room is full, what comes from further addresses is counted together by kind and route,
without an address. Beyond that findings are left out, and the log says how many. The
database keeps 20,000, 100,000 or 500,000 records, and none for longer than the operator's
retention says.

**No credential is in a record.** The address, the headers and the explanation are
shortened, and what looks like a credential is taken out, before anything is written or
shown. Bodies are not kept.

**What a backend leaks is no finding about who asked.** The record names no client, so the
visitor is not blocked for what the backend did. The text says to whom it went.

**What was only watched says so.** Its outcome is `detected`, and it does not count as
mitigated.

**A request counts once for each kind**, whoever finds it how often.

## Consequences

- Findings of up to a second, and counts of up to ten, are lost if the process is killed.
- Two nodes that share a database write one record each for the same client.
- A client that changes its behaviour within a minute, so that other rules match, gets
  another record. The room is the bound on that.
- Connections turned away on TCP and UDP entrypoints are not recorded here.
- The records of the Go gateway are not taken over. Nobody runs it in production.
