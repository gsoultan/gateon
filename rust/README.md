# Gateon in Rust

The Rust gateway (`gateon`), and the suite it is judged by
(`gateon-conformance`): see
[ADR 0120](../doc/adr/0120-the-rust-gateway-is-held-to-what-the-go-one-answers.md).
The Go gateway is the one that is released until this one takes its place.

```
make conformance                                   # this tree's Go gateway
GATEON_CONFORMANCE_BINARY=/path make conformance   # any other gateway
make conformance CONFORMANCE_ARGS="--only waf"     # one suite
make conformance-bless                             # record new answers
make conformance-rust                              # this tree's Rust gateway
make rust                                          # fmt, clippy, tests
scripts/goreleaser-rust.sh                         # archives and packages, in dist/
scripts/packages-check.sh dist                     # installs and tries them
```

| Suite | What it holds |
| :--- | :--- |
| `management` | every route and call, as a stranger, a viewer, an operator and an administrator |
| `sign-in` | first run, passwords, second factor, accounts, other sites, signing out |
| `configuration` | saving, refusing, hiding secrets, export and import, restarts |
| `middlewares` | every middleware, from `surface/middlewares.json` |
| `proxy` | routes, balancing, WebSocket, event streams, TLS, TCP and UDP |
| `wire` | malformed and ambiguous requests, byte for byte |
| `waf` | ordinary traffic and attacks (`surface/attacks.jsonl`) at every level |

## Variables

The Rust gateway reads the variables of the Go one. At the start it names each
`GATEON_` variable that is set and that it does not read, and says what took
the place of those that are retired (`gateon/src/config/retired.rs`, see
[ADR 0162](../doc/adr/0162-a-setting-that-nothing-reads-is-read-or-gone.md)).

These are new or do more than before:

| Variable | What it does |
| :--- | :--- |
| `GATEON_HA_INTERFACE` | the network interface the shared address goes to, before `ha.interface` |
| `GATEON_HA_PRIORITY` | this gateway's priority, 1 to 255, before `ha.priority`: two gateways can then have the same settings |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | the collector traces are sent to, over HTTP, before `otel.endpoint` |
| `OTEL_EXPORTER_OTLP_HEADERS` | what it wants to hear with them, such as `api-key=abc,tenant=shop` |
| `OTEL_SERVICE_NAME` | what this gateway is called there, before `otel.service_name` |
