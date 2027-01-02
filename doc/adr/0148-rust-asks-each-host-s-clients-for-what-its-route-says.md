# 148. The Rust gateway asks each host's clients for what its route says

Date: 2027-01-02

## Status

Accepted. `sec` drives; `perf` challenges. It carries the TLS options of a route, `tls_binding`, `xfcc` and
JA4 over to Rust. The gateway is built on a branch of kinetio-http (its pull request 41) until 0.2.8 is out.

## Context

kinetio-http took one TLS configuration for a listener and showed nothing of the handshake. So a route with
TLS options was served to nobody over TLS, `tls_binding` refused every session, `xfcc` only removed the
header, and a client had no JA4 unless a proxy in front said one.

## Decision

**The plan holds one configuration for every set of options that a route uses**, and one of the gateway's
own. Each handshake takes the one of the host it names. A set of options changes only what it says. A
change is in force for the next handshake, without a restart.

- A name of its own goes before a domain, and a smaller domain before the one it is in.
- Of two routes of one host, the options hold for the host. Two sets for one host cannot both hold: the
  first is used, and the plan says which route nobody can reach. The same is said of a route that names no
  host, or a whole domain with `sni_strict`.
- What cannot be put in force serves nobody: an authority whose file is gone, or options that are not
  there. Go went on without those options.
- Session tickets belong to one set of options as it is now. A session that began without a certificate
  does not go on where one is needed.

**A request is answered 421 when its connection was made on other terms than its route has now.** A client
names one host in the handshake and another in the request. Go compared the names of the options; this
compares what they say, so a connection from before a change does not outlive it. Where a trusted proxy
ended TLS, the proxy was there to ask.

**`tls_binding` is as in Go**, with the same cookie and the same proof, and the binding also takes over
`Partitioned`, without which a browser would keep the two apart.

**`xfcc` tells the subject and the names only of a certificate that was checked against an authority.** Who
makes a certificate writes in it what they like. Of one that nobody checked it tells the hash, which a
backend can compare. Go told everything.

**JA4 is computed from the client's own greeting**, as its definition says. Over a connection from a trusted
proxy only the proxy's word counts: its own greeting is the same for all clients.

`alpn_protocols` takes `h2`, `http/1.1` and `h3`, and anything else is refused when it is saved.
`prefer_server_cipher_suites` does what it says; Go ignored it. `GATEON_ENTRYPOINT_HANDSHAKE_TIMEOUT` is
read, with the same five seconds, and covers the handshake alone.

## Consequences

A handshake computes one JA4 and looks through the hosts that are served over TLS. Requests pay for a
comparison of 32 bytes, and only on routes with options.

When somebody saves anything, the configurations are built again. The keys of the tickets stay as long as
the terms do, so clients do not all have to shake hands again.
