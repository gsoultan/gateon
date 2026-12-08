# 113. Traces are written in large blocks

Date: 2026-12-08

## Status

Accepted. `data` drives: the trace store is the second largest thing gateon
writes to disk. `perf` challenges what it costs, `obs` checks the numbers. No
trust boundary moves and nothing on the request path changes.

## Context

The trace store's open said it compressed traces "with Zstd (Pebble defaults
to Snappy) for a smaller on-disk trace footprint". Nothing set a compression,
so traces were Snappy in Pebble's default 4 KiB blocks. A trace is about 1.3 KB
of JSON, so a block held about three, and the compressor saw too little to
find what repeats between traces: header names, routes, user agents, services.

The store is bounded by size, not age (ADR 0049), so how densely it stores
traces decides how much history a gateway keeps. At 100 requests a second the
2 GiB `standard` budget held about 11 hours, while the retention setting said
7 days.

## Measurements

40,000 traces recorded from a running gateway on `standard` were copied five
times to make 200,000. Each set was written through Pebble v1.1.5, flushed and
fully compacted. The build is CGO-free, so Pebble's codecs are pure Go. Times
are process CPU.

| Blocks | On disk a trace | Write + compact | Scan all, 3 times | One point read |
| :--- | ---: | ---: | ---: | ---: |
| 4 KiB Snappy (before) | 517 B | 1.11 s | 0.83 s | 13 us |
| **32 KiB Snappy** | **258 B** | **0.84 s** | **0.48 s** | **21 us** |
| 16 KiB zstd | 215 B | 2.01 s | 1.57 s | 63 us |
| 32 KiB zstd | 174 B | 1.71 s | 1.07 s | 75 us |

Synthetic traffic repeats more than real traffic, so the ratios are an upper
bound. The order of the rows is not.

## Decision

The trace store's level options are Snappy in 32 KiB blocks (`traceLevels` in
`internal/telemetry/store.go`). Like Pebble's default, the options are a
single entry. Pebble applies it to every deeper level and doubles the target
file size each time, so file sizes are unchanged.

**zstd was the first choice and is rejected.** It would have stored a third
more history than 32 KiB Snappy. But in a CGO-free build, Pebble v1.1.5
decodes zstd through a path that fails reads with `pebble/table: decompressed
into unexpected buffer` and panics with `Release called on a BufferPool with
in-use buffers`. The trace budget's tests (`TestTheTraceStoreIsHeldToItsSizeBudget`)
and the trace archiver's tests failed on it at once. v1.3.8 carries the same
Pebble, so a rollback could not have read those tables either. Revisit it only
with a Pebble whose pure-Go zstd path is fixed, and with those tests green.

No tunable is added. `GATEON_TRACE_STORE_MAX_MB` is still the one knob for
trace disk, and the same budget now holds about twice as many traces.

## Consequences

- About 260 bytes a trace on disk instead of about 520, so 2 GiB holds about
  23 hours at 100 requests a second instead of 11.
- Writing and scanning cost less CPU than before. Reading one trace decodes a
  32 KiB block: about 21 us instead of 13.
- Tables written before keep 4 KiB blocks until a compaction rewrites them.
  Block size is a writer setting, so any reader, the previous release's
  included, reads both.
- Not done here: the Traces page still shows the retention setting rather than
  the oldest trace actually kept.
