# Gateon in Rust

The workspace the Rust gateway is written in. So far it holds only the suite
that gateway will be judged by: see
[ADR 0116](../doc/adr/0116-the-rust-gateway-is-held-to-what-the-go-one-answers.md).

```
make conformance                                   # this tree's Go gateway
GATEON_CONFORMANCE_BINARY=/path make conformance   # any other gateway
make conformance CONFORMANCE_ARGS="--only waf"     # one suite
make conformance-bless                             # record new answers
make rust                                          # fmt, clippy, tests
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
