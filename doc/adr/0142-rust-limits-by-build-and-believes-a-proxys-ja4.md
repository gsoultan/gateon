# 142. The Rust gateway limits by client build, and believes a trusted proxy's JA4

Date: 2027-01-02

## Status

Accepted. `net` drives; `sec` challenges.

## Context

A `ratelimit` can count by `ja4h` or `fingerprint`. The Rust gateway answered 503 for both, so that a
guard that was not there did not pass by unnoticed. A fingerprint says which software asks, not who:
everybody with the same browser has the same one.

## Decision

**Both count the clients of one build on one network**, an IPv4 /24 or an IPv6 /64, as blocks do. The
method, and whether there is a cookie or a referer, are left out, or a client would leave its referer
out and have a new allowance. This goes for a limit shared over Redis too.

**`fingerprint` takes the client's TLS into account, `ja4h` does not.** That is the only difference
between the two.

**`X-JA4-Fingerprint` is believed from a proxy in `GATEON_TRUSTED_PROXIES` alone**, as
`X-Forwarded-For` is, when it is there once and has the form of a JA4. Two of them mean that the proxy
added to what the client sent. Findings show it, and a block of a build finds its clients by it.

## Consequences

- A client that changes what it says it is, such as leaving out `User-Agent`, is another build. There
  are few of those, so it has a few allowances and not any number. `ip` has no such gap.
- The JA4 of clients whose TLS ends at this gateway is not known yet; kinetio-http does not show the
  greeting. Until then `fingerprint` counts those as `ja4h` does.
