# 135. The Rust gateway keeps the backends it found last, and lets those of a higher priority stand by

Date: 2027-01-02

## Status

Accepted. `net` drives; `sec` challenges.

## Context

A service can name a place where its backends are listed instead of listing them: DNS, mDNS,
Consul, etcd, Eureka or ZooKeeper. The Go gateway looks there every half a minute. Its first look
is half a minute after the start, and until then such a service answers nobody. It cannot use a
plain name for a service that is not on port 80. It turns the priority of an `SRV` record into a
share, so that a server meant for emergencies gets nearly half of the requests. It takes a port
that Eureka says is closed. And it says nothing when a look fails.

## Decision

**The first look is at once, and the next every 30 seconds.** While nothing was found it is
tried again after 5.

**What is found takes the place of the listed backends. What is not found takes nobody's.** An
empty answer, a registry that is down and a name server that fails leave the last backends where
they are. The health checks tell which of them are still there, and they know better than a
registry that has lost its memory. The listed backends serve until something is found.

**A backend that stays keeps its state**: its health, its open connections, its numbers. Only the
ones that came or went are new or gone. So a cluster whose pods change all the time costs no
connections to the others.

**The lowest priority of `SRV` records gets all of the requests, and the others stand by**, as
RFC 2782 has it. They are used, the next lowest first, once all of the first are out.

**An answer that does not fit in a datagram is asked for over TCP.** A service with many pods has
such answers, and a cut one would make some of them disappear.

**No found backend may be what no listed one may be**: a cloud's metadata service, or the
gateway's own management listener. It is left out, and the log says so. The place that is asked may
not be one of them either, which is refused when the service is saved.

**A service has 1,024 found backends at most**, and a registry's answer 8 MB.

## Consequences

- `dns:name:port` is new. It means the addresses of a name, each at that port, which is what a
  headless Kubernetes service and every TCP service need.
- `etcd:http://host:port/prefix` is new, as `eureka:` and `zk:` have it. Without a host it is
  etcd on this host. etcd is asked through its JSON gateway, which it has on by default.
- Consul is where `CONSUL_HTTP_ADDR` says, with `CONSUL_HTTP_TOKEN` and `CONSUL_HTTP_SSL`, as for
  Consul's own programs. Its other variables are not read. Its certificate has to be from an
  authority that this host trusts.
- mDNS asks for IPv4 addresses. A host that answers for a name is believed, which is how mDNS
  works: it is for networks where everybody is trusted.
- Who may change a discovery URL has not changed: where a route has credentials for its backend,
  only an administrator.
