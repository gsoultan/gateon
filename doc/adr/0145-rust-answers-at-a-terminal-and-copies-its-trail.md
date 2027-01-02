# 145. The Rust gateway answers at a terminal, and copies its audit trail to another host

Date: 2027-01-02

## Status

Accepted. `sec` drives; `ops` and `arch` challenge. It carries ADR 0099 over to Rust, and the commands
`version`, `top`, `export-waf-corpus` and `admin reset`.

## Context

The Rust binary took no words: whatever followed `gateon` was ignored and a gateway started. Somebody
who typed `gateon version` beside a running gateway had a second one on the same database. And who had
taken over an administrator's account could not be thrown out from the host, nor was there a copy of
what they did that they could not reach.

## Decision

**A word that is no command is refused**, and so is an option that nobody reads. Only `gateon` alone is
the gateway.

**`admin reset` starts itself again with the variables of `/etc/default/gateon`** that are not set.
Changing the environment of a running process is not safe in Rust, and a secret that `global.json`
names with `$env:` has to be there when it is read.

**Root gives the files back without following links.** The gateway's own account can write where its
database is, so it can put a link named `gateon.db-wal` there. The Go command does
the same. New here: a database that was not there before belongs to who has the directory, and not to
root.

**The copy does not depend on whether the trail is on.** That is a switch in the dashboard, and off at
first. In the Go gateway nothing was sent while it was off, so a stolen session could end the copy
after all. Here the entries are sent either way; those that are in no trail have no signature.

**The connection is there before it is needed.** It is looked after five times a second, so
`gateon_audit_forward_connected` says whether the next entry will get through, and not how the last
one fared. After a failure the pause grows from half a second to half a minute.

**Two queues of 1024**: what somebody did, and refused sign-ins, which anybody can cause. The first go
first. The second label of `gateon_audit_forward_dropped_total` is `refused` and not `system`, for the
Rust gateway writes nothing into the trail in its own name.

**What waits when the gateway ends is sent**, for at most five seconds: whoever ends it may be the one
who should not have been there. `admin reset` sends its own entry in the same way.

**What cannot work keeps the gateway from starting**: an address that is none, an authority that
cannot be read, or one for a receiver without TLS.

## Consequences

- An entry may arrive twice, and one that a broken connection had already taken may be lost. The
  `previousHash` of the next one shows that, where entries are signed.
- `upgrade`, `upgrade-helper`, `install`, `advisory-worker` and `export-waf-features` are not commands
  of the Rust binary yet.
