# 116. Security events go to a Wardeon hub in batches, off the request path

Date: 2026-12-28

## Status

Proposed. `arch` drives: a new package and a new outbound integration that
holds a credential, so a trust boundary moves and `sec` co-signs. `sec`
challenges where the events and the token may go. `mem` and `conc` own the
queue and the worker; `api` the new global section and the copied proto;
`ux` the settings card; `ops` the new tunable.

## Context

Wardeon is the project's own SIEM (github.com/gsoultan/wardeon). Its hub
takes events over one RPC, `wardeon.v1.IngestService/Push`: a batch of
events, each with a time, a source, a severity, a message and ECS-named
fields, in binary protobuf only, accepted or refused whole, at most 1 MiB.

Gateon already exports to SIEMs through `internal/security/siem`, but that
exporter is configured only through `GATEON_SIEM_*` variables, sends one
event per request in JSON, CEF or syslog, and ships raw threats only when
another variable says so. None of that fits a hub that wants batches of
protobuf, and an operator who runs Wardeon beside the gateway should be able
to point one at the other from the dashboard.

## Decision

1. **A sink of its own.** `internal/security/wardeon` sits beside
   `internal/security/siem` and is fed by the same threat consumer and
   incident callback in `cmd/gateon/threatpipeline.go`. Every recorded threat
   goes out as source `gateon.waf`, every correlated incident as
   `gateon.correlation`, with fields named by ECS where one fits
   (`source.ip`, `url.original`, `http.request.method`, `rule.name`,
   `threat.technique.id`...) and under `gateon.` otherwise.
   `gateon.held_against_source` carries ADR 0055's answer, so the hub can
   tell a bystander from an attacker.
2. **The proto is copied, not shared.** `proto/wardeon/v1/ingest.proto` is a
   copy of Wardeon's file, with the commit it came from in its header. Wardeon
   owns it; a change is made there and copied here. Its generated Go is not
   committed, like the rest of `proto/`.
3. **Nothing waits on the hub.** `Ship` is a non-blocking send into a queue
   of `TierDefaults.WardeonQueueEvents` events (512 minimal, 2,048 standard,
   16,384 enterprise; `GATEON_WARDEON_QUEUE_SIZE` overrides it). When it is
   full, events are dropped and counted. One worker goroutine, supervised and
   stopped by the root context, builds batches of at most 256 events or
   512 KiB and sends one when it is full or two seconds after its first
   event. The threat consumer is already off the request path; this keeps the
   consumer from ever waiting either.
4. **Bounded events.** Each event is cut before it is queued: a 2 KiB
   message, 1 KiB values, 64-byte names, 32 fields, every string made valid
   UTF-8. Protobuf refuses to encode invalid UTF-8, and a request path is
   whatever bytes the client chose, so without the repair one hostile request
   would make every batch it landed in fail forever. What is cut is counted in
   the event's `lost`, which the hub shows.
5. **Retry as the hub asks.** A failed batch is sent again unchanged, with a
   backoff from one to thirty seconds, while new events wait in the queue. A
   batch refused as malformed (`INVALID_ARGUMENT`) is counted as rejected and
   not sent again; one refused as too large is split once. On shutdown the
   worker makes one attempt, bounded by five seconds.
6. **Configured in the dashboard, in force on save.** `GlobalConfig.wardeon`
   holds `enabled`, `url`, `token` and `sender`. A registry listener applies
   it to the running exporter, so turning export on or off, or changing the
   hub, applies on save on REST, Connect and gRPC alike, which all save
   through `UpdateGlobalConfig`.
7. **The trust boundary.** The section is administrator-only (ADR 0040):
   whoever sets it decides where every recorded attack goes. The token is a
   stored secret (ADR 0028): returned as the placeholder, accepted as a
   `$env:`/`$vault:`/`$aws-sm:` reference, encrypted at rest when a key is
   set, and kept across a save only while the URL's origin is unchanged. A
   save that would send a token over plain `http://` to anything but this
   host's loopback is refused. The client follows no redirect, requires TLS
   1.3, and sets every timeout explicitly.
8. **The dashboard says what it is doing.** The security posture report
   carries the exporter's status: on or off, URL, sender, queue fill, events
   sent, dropped and refused, failed calls, and the last failure in the
   gateway's own words, never the raw error. The settings card shows it.

## Consequences

- One more goroutine and one more broadcaster subscription on every tier,
  even with export off, because export can be turned on at any time. While it
  is off a threat costs the consumer one atomic load.
- The queue's memory is bounded by its size times a bounded event: about
  3 MiB on minimal, 12 MiB on standard and 96 MiB on enterprise at the
  ceiling, typically a sixth of that.
- An older release ignores the `wardeon` key in `global.json` and, if it
  saves the global configuration, drops it. Rolling back therefore turns
  export off until it is entered again; nothing else depends on it.
- `internal/security/siem` is unchanged and can run alongside.

## Not done

- A "Test connection" button that pushes one event with the saved settings.
- A minimum severity filter. Wardeon decides what to keep.
