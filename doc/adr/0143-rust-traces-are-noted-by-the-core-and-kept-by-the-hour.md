# 143. The Rust gateway notes traces on each core, and keeps them in a file for each hour

Date: 2027-01-02

## Status

Accepted. `obs` and `data` drive; `sec` and `mem` challenge.

## Context

The Traces page lists the last requests, searches a period, shows one request in full, and lists and
gives away the archive. The Go gateway keeps traces in Pebble, and packs each hour into the archive.
The Rust gateway answered all of these questions with nothing. The dashboard showed an empty page
that looked like a gateway without traffic.

A trace is the largest thing that is written for each request. It has the headers of both sides, and
those have credentials in them.

## Decision

**A request pays for a copy of what it said.** The core appends it to memory of its own that is used
again and again. Making JSON of it, leaving credentials out, packing and writing are the work of a
job that runs each second on a thread for such work. What waits for it is at most 4, 16 or 64 MiB by
profile. What does not fit is counted, left out, and said in the log once a minute.

**Every request that does not go well is traced**, whatever `GATEON_TRACE_SAMPLE_RATE` says, unless
it is 0. A sample of one in a hundred would leave out ninety-nine failures in a hundred, which are
what the page is opened for. `minimal` traces nothing unless told to, as before.

**A file for each hour, in pieces.** A piece is a zstd frame of at most 1 MiB of NDJSON. Before each
is a frame that every zstd tool skips, with the time of each line and the length of the piece. A
search reads those and unpacks only the pieces that meet the period. Each piece has a checksum. One
that is damaged is left out, and what was half written when the power went is written over. So
`zstd -dc` reads a live file, and an archived one is the same with fewer and larger pieces.

No database is needed for that. Traces are written once, in nearly the order of time, and let go by
the hour. A store that sorts and compacts would write everything several times.

**The packing is `ruzstd`**, which is Rust throughout. It packs about 117 MB of traces in a second on
one core, to about a tenth. The C library is faster, and would be another part that is not Rust.

**Limits.** Live traces go after `log.access_log_retention_days` (7 where it is not set) or when they
take more than `GATEON_TRACE_STORE_MAX_MB`, the oldest first. The archive has limits of its own, over
all nodes together. Nothing is written when less than a twentieth of the disk, or 1 GiB, is free. An
hour that cannot be archived waits a day for that, but not when room is needed.

**A search looks through at most 200,000 traces or 256 MiB**, says so, and can go on from there. One
runs at a time and eight more may wait, so that searches cannot take all memory or all threads.

**An archive is sent in parts**, so its size does not matter to memory. Four are sent at once.

## Consequences

- `GATEON_TRACE_DIR` holds `traces-<hour>.<node>.ndjson.zst` files instead of a Pebble store. Traces
  of a Go gateway stay where they are and are not read. The archives have the same names and places. Any
  zstd tool reads both, but a search finds nothing in one that the Go gateway wrote: it does not say
  which traces are where. Nobody runs the Go gateway in production, so no reader was written for them.
- The last second of traces is lost when the process is killed. It is written when it is stopped.
- What is noted after an hour is in the archive alone, such as a request that took a day, is left out.
- Bodies are not captured. The `debugger` setting for that has no place on the dashboard, and is not
  in the Rust gateway yet.
