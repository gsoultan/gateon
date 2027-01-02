# 156. The Rust gateway does what a Kubernetes object asks for, or says that it does not

Date: 2027-01-02

## Status

Accepted

## Context

In a Kubernetes cluster, Gateon turns `Ingress` objects and `HTTPRoute` objects
of the Gateway API into routes and services. The Go gateway does it with the
client library of Kubernetes. Reading that code for the port showed places where
an object asks for one thing and gets another without a word:

- the port in a backend was not used, and every service was asked on port 80;
- of several backends only the first got requests, whatever their weights were;
- a service that no route used any more stayed for good;
- an `Exact` path of `/` took every path;
- without the definitions of the Gateway API in the cluster, the client tried
  again without end and filled the log.

Who may write an `Ingress` in some namespace is seldom who runs the gateway.
So what such an object says is input, and a mistake in reading it can hand over
the requests of somebody else.

## Decision

**The API is asked directly.** The two kinds are two lists and two watches over
HTTP, done with kinetio-http like every other request of the gateway. The
authority and the token are those of the pod's service account, and the token is
read for each request since Kubernetes replaces it. A watch is asked for five
seconds at a time, because the client reads whole answers: a change is seen
within about five seconds. A list comes 250 objects at a time, and a cluster
with more than 10 000 of one kind is not followed but told about.

**What cannot be done as asked is left out and told, once.** These are:

- a default backend of an `Ingress`, which would take every request that no
  other route takes;
- a rule with filters, since the Gateway API forbids passing requests on as if
  there were none, and a match on the query or on a header by a regular
  expression;
- a backend that is no `Service`, names no port, or is in another namespace,
  whose permission (`ReferenceGrant`) is not read. The whole rule goes with it:
  the other backends would get its requests;
- a value with a backtick or a control character, which could end its place in
  the rule and have the rest read as more of the rule.

**Everything else is done as it says.** The port is used. One with a name is
looked up as an `SRV` record in the cluster's DNS. Several backends get their
requests by weight. An `Ingress` rule without a host is for all hosts.

**An administrator can add to such a route.** Only what the object decides is
written: the rule, the service, and for an `Ingress` with or without the
`kubernetes.io/tls-acme` annotation whether there is a certificate from an
authority. Middlewares, a priority and the like stay. Every 30 seconds, and
after every change, the routes are compared with what is asked for, and only a
difference is written.

**A cluster that does not answer takes nothing away.** Routes are removed only
for a kind that has been listed since the gateway started. Being told that there
is no such kind counts as an empty list; being refused or not answered does not.
What is removed has both an id and a name that only this makes.

**It is written with the rights of somebody who is no administrator**, so an
object cannot bring in what only an administrator may save.

## Consequences

- Ids changed: the namespace and the name stand with a dot between them, which a
  namespace cannot have. In Go, `a-b` in `c` and `b-c` in `a` could come out the
  same.
- As in Go, `ingressClassName` and `parentRefs` are not looked at, and neither
  are `Gateway` and `GatewayClass`. With another controller in the same cluster,
  `GATEON_K8S_WATCH_NAMESPACE` is the way to part them.
- `kubernetesIntegration.gatewayAPI` of the Helm chart gives the right to read
  `HTTPRoute`. Without it, and with no Gateway API in the cluster, one warning
  after each start says that they cannot be followed. With it there is none.
- Several gateways with one database do the same work and write the same: who is
  second finds no difference.
- It is tested against a stand-in for the API, over HTTP and over TLS, and not
  yet in a real cluster.
