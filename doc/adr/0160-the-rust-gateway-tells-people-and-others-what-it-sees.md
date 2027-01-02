# 160. The Rust gateway tells people and others what it sees

Date: 2027-01-02

## Status

Accepted

## Context

The dashboard has settings for alerts and playbooks, for anomaly detection and
for sending traces to a collector. The Rust gateway stored them and did
nothing. Porting the Go code line by line was no answer: some of its detectors
had thresholds nobody could explain, and one of the promises of this port is
fewer false positives.

All three judge or tell after a request has been answered. What an attacker
sends decides how much there is to tell, so everything that waits needs an end.

## Decision

**Alerts** (`usecase/alerts.rs`). A playbook names a kind of finding, a score
and what to do: tell, block for a while, or ask for work first. What is done
with the gateway itself, such as switching off the audit trail or weakening
the firewall, is told to every destination without a playbook, because a
playbook that nobody wrote must not be why nobody knows. Those wait apart from
findings, so no flood of attacks pushes them out. Each of the two queues has
256 places. A change of the destinations is still told to those who were there
before it.

**What is unusual** (`domain/unusual.rs`). The last five minutes are compared
with the hour before, and only once there are ten minutes to compare with. Ported: more errors or
slower answers than usual, guessing of passwords, scanning, repeated attacks,
groups of clients that do the same in the same order, and impossible travel of
a signed-in user. Every one needs a lot of evidence to say something and more to
turn somebody away. A refused token or an ended session is not a guess: an
application that nobody looks at repeats those for ever.

**Not ported, on purpose:**

- The neural and graph detectors. Nobody can say why they fired, and every
  block here has to name its reason.
- Robotic timing and heartbeats. Monitoring and mobile apps are regular.
- Names that look generated. Cloud hosts are called like that.
- A first visit straight to a sensitive path. That is a bookmark.
- Slow clients, geofences, the management name and routes that are not
  listed: other parts of the gateway already act on them.
- Behavioural fingerprints and changed devices. They compared headers that the
  client writes.

**Traces** go to an OpenTelemetry collector over HTTP as protobuf
(`usecase/spans.rs`). `OTEL_EXPORTER_OTLP_ENDPOINT`,
`OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_SERVICE_NAME` go before the settings.
What a collector has no time for is sent again; what it refuses is not. What
waits is bounded in bytes, and what is left out is counted in the log.

Two things are different from Go. A span is named after the method and route
and not the path, because a client can think of any number of paths. And the
values in a query are not sent, only the names.

**No address leads inside.** Destinations and collectors are looked up again
before each letter, and refused when the name leads to the metadata service of
the cloud.

## Consequences

- A findings list of the Rust gateway is shorter than that of Go on the same
  traffic.
- A gateway that was just started finds nothing unusual for ten minutes.
- Impossible travel needs a city database; the settings refuse the switch
  without one.
