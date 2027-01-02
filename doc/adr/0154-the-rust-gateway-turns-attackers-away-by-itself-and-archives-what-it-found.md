# ADR 0154: The Rust gateway turns attackers away by itself, and archives what it found

Date: 2027-01-02

## Status

Accepted. `sec` drives; `mem` challenges. It carries ADR 0026, 0029, 0031, 0055
and 0094 over to Rust.

## Context

Several settings were read by the Go gateway and not by the Rust one: who is
turned away after repeated attacks and for how long, where findings go when
their time is over, which headers no client may send, which sites may use the
management API, and how long a session is believed without asking the database.
One of them was a hole. Rust passed `X-Original-URL`, `X-Middleware-Subrequest`
and the method overrides on from any client, which ADR 0094 had closed in Go.

## Decision

**Only attacks turn somebody away.** What the firewall refused, a trap that was
walked into, and malware count. A limit, a country and a bot check do not, nor
does a refusal that follows from an earlier one. A build of client is turned
away on its network after 3 attacks within ten minutes, as long as they come
from 4 addresses at the most; an address after attacks of 5 different builds. An
incident of two kinds or more costs reputation, once. Only where
`GATEON_MITIGATION_AUTO_SHUN` is on does a critical one of three kinds turn the
address away.

**Some are never turned away by the gateway itself.** In addition to loopback
and `GATEON_MITIGATION_ALLOWLIST`, these are the addresses of private networks.
One of those that attacks is most often a proxy that does not say for whom it
asks, and blocking it would block everybody. A person can still do it.

**A block by the gateway ends, and a person's word goes before it.** An address
is turned away for 15 minutes, and twice as long each time it is back within a
day, up to a day. Whoever is let back in by a person is not turned away by the
gateway for a day after. Both are in the table `former_blocks`, so that they
hold for all gateways on a database and over a restart. Rows older than a day go
with the next block.

**Findings are in a file before they are gone.** Each file has up to 500 of
them, one to a line, compressed, and is named after the first and the last. The
directory has a limit (256 MiB, 1 GiB or 10 GiB by tier), and the oldest files
make room. When a file cannot be written, the findings stay in the database
until there are twice as many as should be: whoever fills the disk must not fill
the database too.

**The headers of a proxy are taken from a client, and counted.** They are left
out of what is sent on, in any spelling, and no middleware sees them.
`gateon_client_internal_headers_stripped_total` says how often that was.
`GATEON_FORWARD_INTERNAL_HEADERS` names those that are to be let through.

**Another site may use the management API only by name.** `management.cors`
works for the origins that are listed. `*` is ignored, and so is a preflight
from any other site. The checks of addresses and host names come first.

**Cloudflare is believed about its own callers alone.** With
`waf.trust_cloudflare_headers` or `GATEON_TRUST_CLOUDFLARE_HEADERS`, the client is
who `CF-Connecting-IP` names, once the way back through `X-Forwarded-For` has come
to one of Cloudflare's addresses, or to a trusted proxy that says nothing about
who called it, as a tunnel may. Go believed the header behind any trusted proxy,
so whoever reached that proxy without Cloudflare could name any address. A
fingerprint of the client's TLS is not believed from Cloudflare, which passes on
what clients say there.

**Files are watched by what is in them.** `GATEON_FIM_PATHS` names them. Up to
100,000 are read every `GATEON_FIM_INTERVAL`, no link is followed, and the
gateway does not wait for it when it stops. A file that can no longer be read is
told apart from one that is gone. The posture report and the log say what
changed.

**No number is kept by the address or the host of a request.**
`GATEON_PER_IP_METRICS` has no meaning here, and there is no series by domain:
whoever sends a request can make up any number of them. The dashboard has the
busiest 200 of each. There are series by country. The limits on rows of paths
(`GATEON_PATH_STATS_MAX_*`) have no meaning either, since only the 2,048 busiest
paths of a day are kept and the others are counted together. The gateway says at
its start which variables are set that it does not read.

## Consequences

- `GATEON_ARCHIVE_ON_RETENTION` now also goes for the audit trail and for
  findings, as its name says.
- `GATEON_THREAT_FOLD_WINDOW_SECONDS=0` is refused at the start. In Go it turned
  the folding off, and with it the bound on rows.
- An attack that is repeated exactly is counted every ten seconds. A client that
  sends one request over and over is turned away up to ten seconds later than
  one that tries different ones; each of them is refused all the same.
- Archives of the Go gateway are not read: theirs have another form.
- The memory for this is bounded: 10,000 builds and as many addresses, and 256
  blocks in one turn.
