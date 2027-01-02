# ADR 0152: The Rust gateway installs a release only through root, and goes back by itself

Date: 2027-01-02

## Status

Accepted. `ops` drives; `sec` challenges. It carries ADR 0087, 0091 and 0105 over to Rust. ADR 0092
(sockets that stay open over a restart) is not carried over yet.

## Context

The dashboard has a button that installs a release. The gateway runs under an account of its own and
may not write its program, so somebody who is root has to. Whoever takes over the gateway must not
become root by asking.

## Decision

**The gateway asks, and root decides.** The gateway fetches the signed list and the archive, and
writes the request last. That file starts `gateon upgrade-helper`, which copies the archive to where
only root can write, and checks the signature, the sum and that the release is newer. It uses the
keys in the program that is installed already. Only root at a terminal (`gateon upgrade
--allow-downgrade`) can install an older release, because who signed an old release signed its
holes too.

**A release counts when it answers.** The helper writes down a random number. The new gateway reads
it when it starts and gives it back. Without an answer in `GATEON_UPGRADE_READY_TIMEOUT` (90 s, from
15 s to 15 min), or after three starts by systemd, the release before comes back. A copy of a
database that is still being made extends the wait to 15 minutes at the most.

**A database is copied before a release changes it**, unless `GATEON_MIGRATION_BACKUP` is off. The
release before puts the copy back when it starts. What was written since is kept next to it, with
`.failed-upgrade` at the end of the name. When there is no copy and the release before cannot use
the database, the new release stays, and that is said.

**What a later release added keeps nobody out.** A release that finds a column it does not know, and
that can be left out, goes on. The same holds for an index that forbids nothing. Before this, the
Rust gateway refused such a database, and nobody could have signed in after a rollback.

**Root follows no link of the gateway's.** All that the two share is opened relative to an open
directory, links are refused, and everything read has a largest size.

**The commands write the units of the packages**, with another path to the program. So there is one
description of how the gateway is kept in bounds. A path that a unit cannot hold, or that the
service could not see (`/home`, `/tmp`), is refused before anything is written.

## Consequences

- The gateway holds an archive in memory while it is fetched: at most 128 MiB. One upgrade is done
  at a time.
- Files that two releases share are read tolerantly: a field that is not known is passed over, and
  one that is missing is no error. Names and meanings may not change.
- While the gateway restarts, connections to it are refused. ADR 0092 avoids that in Go. To take
  over sockets needs code that this workspace does not allow (`unsafe`), so it is a step of its own.
- Only Linux with systemd is supported. Elsewhere the dashboard says how the gateway was installed,
  and has no button.
- The list of keys stays in `internal/selfupdate` until the Go code is removed, because both build
  it in.
