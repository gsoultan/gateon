# ADR 0151: The Rust gateway shows a host to be ours in a handshake, where the settings say so

Date: 2027-01-02

## Status

Accepted. `net` drives; `sec` challenges. It replaces what ADR 0134 says about TLS-ALPN-01.

## Context

The dashboard offers two ACME challenges: HTTP-01 and TLS-ALPN-01. The Rust gateway stored the
choice and always used HTTP-01, because its listener could not choose by what a client offers.
Now it can (ADR 0148 and the change to kinetio-http it needs). Who has only port 443 open gets no
certificate without TLS-ALPN-01.

## Decision

**The setting is read each time a certificate is signed or renewed.** `tls-alpn` uses
TLS-ALPN-01, `http` or nothing uses HTTP-01. Any other value is refused when it is saved. One
that comes from a file or the environment is warned about, and HTTP-01 is used, as in Go.

**Only who greets like an authority gets the certificate that shows it**: who offers
`acme-tls/1` and nothing else, over TCP, for a host that is being looked at right now. It is made
for that one proof, its key is never written down, and it is gone when the authority has decided.

**A connection like that is served nothing.** No client certificate is asked for in such a
handshake, or the authority could not finish it. But whoever offers `acme-tls/1` gets one, and
could then go on in HTTP, past a client certificate that everybody else has to show. So every
request on a connection that was made on none of the gateway's own terms is answered 421, and
that is looked at before the dashboard, the health checks and the routes.

## Consequences

- With several gateways behind one address, TLS-ALPN-01 works only when the authority reaches the
  gateway that asked. It is not passed on. HTTP-01 has no such limit and stays the usual one.
- With a proxy in front that ends TLS, TLS-ALPN-01 cannot work, as with any gateway.
