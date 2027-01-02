# 134. The Rust gateway has certificates signed only for hosts that somebody named, and before anybody visits

Date: 2027-01-02

## Status

Accepted. `sec` drives; `net` challenges.

## Context

A route can ask for a certificate from Let's Encrypt without anybody adding one. The Go
gateway gets it when the first visitor asks for the host, from inside the handshake. That
visitor waits for an authority on the Internet. And a route for `*.example.com` gets one for
any name under it that a stranger makes up: an authority signs a limited number of them for a
domain in a week, and a stranger can use them up. Each gateway keeps its own copy unless there
is a Redis to share.

## Decision

**The gateway knows the hosts beforehand.** They are the hosts of the routes that ask for it,
and the domains of the TLS settings. Once a minute one gateway on the database takes the hosts
that have none and has them signed. A handshake only reads.

**A route for every host of a domain gets certificates for the hosts that the settings list**,
and for no other name.

**A host is shown to be ours over HTTP (HTTP-01), and any gateway can answer.** The answer to a
token is the token and the mark of the account's key, and the account is in the database. So it
does not matter which gateway the authority reaches, and no token has to be passed around. The
mark is no secret, and it is worth nothing to who has not the key. Only hosts that have their
certificate from here answer; what the backend of another host does about certificates is left to
it. The answer comes before every block and before a request is sent on to HTTPS, for an
authority looks from wherever it likes and without TLS.

**The certificates are kept with the others the gateway has signed**: in the database, the keys
encrypted when there is a key for that, renewed by one gateway when a third of their time is
left, and removed when nobody wants them. One that failed is tried again after an hour, because
an authority refuses who asks too often.

**What was renewed is presented at once.** Writing a certificate to the disk now has the plan
read again, and connections to backends made anew. Before, a renewed one was presented only after
some other change, or a restart.

## Consequences

- After a route is saved it takes up to a minute and the authority's time until the host has its
  certificate. Until then it is served with the certificates of the settings, if there are any.
- Port 80 has to reach the gateway, as with the Go one. TLS-ALPN-01, which would need only
  port 443, has to wait until the listener can choose by what a client offers. The setting for it
  is taken and HTTP-01 is used.
- Certificates that the Go gateway has in its own directory are not taken over. They are signed
  anew.
