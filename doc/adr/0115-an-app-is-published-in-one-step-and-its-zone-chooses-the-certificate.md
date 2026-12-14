# 115. An app is published in one step, and its zone chooses the certificate

Date: 2026-12-12

## Status

Accepted 2026-12-12, for phase 1, with the changes recorded under
"Phase 1 as built" at the end. Mutual TLS to services, the first part of
phase 2, as recorded under "Phase 2: mutual TLS as built", co-signed by `sec`
as ADR 0086 requires for a trust anchor. Let's Encrypt over DNS-01 and the
zone's own origin-pull certificate, the rest of phase 2, as recorded under
"Phase 2: DNS-01 and the zone's origin-pull certificate as built", also
co-signed by `sec`, since the second adds a trust anchor. `arch` drives: a new domain service that writes
services, middlewares, routes and certificates in one operation, and a new
outbound integration that holds a credential. `sec` challenges the credential,
what the gateway may change in someone's DNS, and the origin exposure behind
Cloudflare. `api` owns the new RPCs, the stored secret and the new table; `ux`
the wizard; `net` the entrypoint and reachability checks; `ops` the new
tunables.

## Context

Putting an app that runs on a private network on the internet takes an
operator five screens today, in an order they have to know:

1. **Services**: create a service whose target is the private address
   (`http://10.0.0.12:8080`), with a health check.
2. **Middlewares**: create, or find, the WAF, rate limit, security headers and
   compression middlewares.
3. **Certificates**: obtain a certificate somewhere else and paste it
   (`POST /v1/certs/paste`), add a `Certificate` entry pointing at the files,
   pick `builtin:cloudflare-origin-ca-*` as its `ca_file` (ADR 0086); or tick
   `RouteTLSConfig.acme_enabled` and hope port 80 is reachable.
   **This step is the one this record removes entirely** (section 2): Gateon
   finds out whether the domain's zone is on Cloudflare; if it is, Gateon
   generates the certificate for that domain or subdomain through Cloudflare's
   API; if it is not, Gateon uses Let's Encrypt. The operator chooses nothing
   and pastes nothing, whether the route is made by the publish wizard or on
   the Routes page.
4. **Routes**: create a route with `Host(\`app.example.com\`)`, choose the
   HTTPS entrypoints, attach the service, the middlewares and the certificate.
5. **Outside Gateon**: create the DNS record, and if the zone is on
   Cloudflare, decide whether it is proxied, set the SSL mode, and remember
   that a proxied origin should accept only Cloudflare.

Each step is ordinary and each has a form. The difficulty is the sequence and
the knowledge between the steps: which certificate source works for this
domain, which entrypoint serves 443, whether a Cloudflare-proxied origin is
reachable from anyone else. Mistakes show up as a site that does not load, a
browser warning, or an origin that the WAF in front of it does not protect.

What already exists and this design builds on:

- Routes, services and middlewares are separate stores
  (`config.RouteStore`, `ServiceStore`, `MiddlewareStore`), each written
  through its domain service (`internal/domain/{route,service,middleware}`).
  There is no transaction across them; the config import writes them one at a
  time and reports partial failure (`importEach`).
- ACME is `golang.org/x/crypto/acme/autocert`: HTTP-01 and TLS-ALPN-01 only,
  issued lazily at the first handshake, authorised per host by the host policy
  in `internal/server/tls.go` (global domain list, or a route with
  `acme_enabled`). DNS-01 was removed from the schema on 2026-08-30 because
  autocert cannot do it (`AcmeConfig` reserves tags 5 and 6).
- Cloudflare's Origin CA roots and the Authenticated Origin Pulls CA are
  built in and pinned (ADR 0086).
- `GetCloudflareIPs` fetches Cloudflare's published ranges, and
  `trust_cloudflare_headers` decides whether `CF-Connecting-IP` is believed
  (invariant 8: the resolver alone decides).
- Stored secrets are write-only on every transport and accept `$env:`,
  `$vault:` and `$aws-sm:` references (ADR 0033, `storedsecret`).

What Cloudflare offers today (checked against `cloudflare/cloudflare-docs` and
`cloudflare/cloudflare-go` v7 on 2026-12-12):

| Need | Endpoint | Token permission |
| :--- | :--- | :--- |
| Verify the token | `GET /user/tokens/verify` (user token) or `GET /accounts/{id}/tokens/verify` (account-owned token) | none beyond the token |
| Find the zone for a host | `GET /zones?name=<candidate>` → `id`, `status`, `type` (`full`/`partial`), `name_servers` | Zone · Zone · Read |
| Read SSL mode | `GET /zones/{id}/settings/ssl` | Zone · Zone Settings · Read |
| Read/create the host's record, write DNS-01 TXT | `GET/POST/DELETE /zones/{id}/dns_records` (`proxied` flag on A/AAAA/CNAME) | Zone · DNS · Edit |
| Issue/revoke an Origin CA certificate | `POST /certificates` `{csr, hostnames[], request_type: origin-ecc\|origin-rsa, requested_validity: 7\|30\|90\|365\|730\|1095\|5475}`, `DELETE /certificates/{id}` | Zone · SSL and Certificates · Edit |

Facts that shape the design:

- **Service Keys are gone.** The Origin CA key (`X-Auth-User-Service-Key`)
  stopped working on 2026-09-30. An API token with SSL and Certificates · Edit
  is the only way to issue Origin CA certificates by API.
- **An Origin CA certificate is trusted only by Cloudflare.** It works for a
  proxied (orange-cloud) record in Full (strict) mode and nowhere else; a
  DNS-only record with one is a browser warning.
- **Cloudflare sends no expiry notice** for Origin CA certificates.
- **Universal SSL covers the apex and first-level subdomains** of a full-setup
  zone. `dev.app.example.com`, proxied, gets no edge certificate without
  Total TLS or Advanced Certificate Manager. A partial (CNAME) setup zone gets
  a certificate per proxied host at any depth.
- **A partial-setup zone is not on Cloudflare's nameservers**, so an NS lookup
  does not find it; only the API does.
- **Automatic SSL/TLS** is the default mode for new zones: Cloudflare probes
  the origin and picks the strictest mode that works, so a valid Origin CA
  certificate is enough to reach Full (strict) there.
- **Zone-level Authenticated Origin Pulls with Cloudflare's shared
  certificate proves the connection came from Cloudflare, not from this
  account.** Any Cloudflare customer can point a proxied record at an origin
  address and present the same client certificate.

## Decision

### 1. Publishing is one operation that writes ordinary objects

A new domain service, `internal/domain/publish`, takes one request and
produces the service, middlewares, route, certificate and (optionally) DNS
record that an operator would have built by hand. **There is no new "app"
entity.** What it creates is a normal service, normal middlewares and a normal
route, edited afterwards on the existing pages; a second way to edit the same
thing is how settings come to save without being read.

It is two calls, so the operator always sees what will happen before it does:

- **`PlanPublish(PublishRequest) → PublishPlan`**. No side effects. Detects
  the zone, checks everything that can be checked, and returns the ordered
  steps (`create`/`reuse`/`skip` for each object), the evidence behind the
  certificate choice, warnings, blockers, and a `plan_hash`.
- **`Publish(PublishRequest, plan_hash) → PublishResult`**. Re-plans, refuses
  with `FailedPrecondition` if the hash differs (the world changed since the
  operator reviewed it), and applies the steps.

```proto
message PublishRequest {
  string host = 1;               // "app.example.com"; no wildcard in v1
  string upstream_url = 2;       // "http://10.0.0.12:8080"
  string path_prefix = 3;        // default "/"
  PublishProfile profile = 4;    // WEB_APP (default) | API | MINIMAL
  CertificateSource certificate_source = 5; // AUTO (default) | CLOUDFLARE_ORIGIN_CA
                                            // | ACME_DNS01_CLOUDFLARE | ACME_HTTP01 | EXISTING
  string existing_certificate_id = 6;
  bool manage_dns_record = 7;    // default true when the zone is on Cloudflare and the token can edit DNS
  bool cloudflare_proxied = 8;   // default true
  string public_address = 9;     // the record's target; default the detected public IP
  bool restrict_to_cloudflare = 10; // default true when proxied
  repeated string entrypoint_ids = 11; // default: every enabled HTTPS entrypoint on :443
  string health_check_path = 12;
  TlsVersionPolicy tls_versions = 13; // TLS13_ONLY (default) | TLS12_AND_13
  KeyType key_type = 14;         // ECDSA_P256 (default) | RSA_2048
  string existing_service_id = 15; // set: reuse this service unchanged, upstream_url ignored
  string upstream_protocol = 16;   // "http" (default) | "https" | "h2c"
  repeated Target upstream_targets = 17; // a cluster: several addresses, with weights
  string discovery_url = 18;       // or discovered: "dns:_web._tcp.app.internal", "consul:app"
  string load_balancer_policy = 19; // "round_robin" (default) | "least_conn" | "weighted_round_robin" | "intelligent"
  bool grpc_web = 20;              // gRPC only; default true: browsers via gRPC-Web, devices native
  repeated string grpc_web_origins = 21; // default ["https://<host>"]; never "*" by default
}

message PublishPlan {
  ZoneDetection zone = 1;
  CertificateSource certificate_source = 2; // what AUTO resolved to
  repeated PublishStep steps = 3;
  repeated string warnings = 4;
  repeated string blockers = 5;  // non-empty => Publish refuses
  string plan_hash = 6;
}

message ZoneDetection {
  DnsProvider provider = 1;      // CLOUDFLARE | OTHER | UNKNOWN
  string zone_name = 2;          // "example.com"
  string zone_id = 3;
  string zone_type = 4;          // "full" | "partial"
  string zone_status = 5;        // "active" | "pending" | ...
  repeated string name_servers = 6;
  string ssl_mode = 7;           // "strict", "full", "flexible", "off", or "" if unreadable
  bool record_exists = 8;
  bool record_proxied = 9;
  string record_content = 10;
  string evidence = 11;          // one sentence: how this was decided
}
```

`PublishResult` lists each step with its outcome and the ids of what it
created, and `rolled_back` when it undid them.

### 2. The zone decides the certificate

`AUTO` resolves in this order; every branch is stated in the plan's
`evidence` so the operator can see why.

| Zone | Record | Certificate | Why |
| :--- | :--- | :--- | :--- |
| On Cloudflare, token can issue | proxied | **Cloudflare Origin CA** (ECDSA P-256, `origin-ecc`), chained to `builtin:cloudflare-origin-ca-ecc` | Cloudflare is the only client; no public CA, no inbound port 80, no rate limit |
| On Cloudflare, token can edit DNS | DNS-only | **Let's Encrypt, DNS-01** through Cloudflare | Browsers connect directly, so the certificate must be publicly trusted; DNS-01 needs no inbound port |
| On Cloudflare, no usable token | any | **Let's Encrypt, HTTP-01** (existing autocert path) if the host resolves to this gateway, otherwise a blocker naming the token permission that is missing | Detection by nameservers alone can see the zone but cannot act on it |
| Not on Cloudflare | — | **Let's Encrypt, HTTP-01/TLS-ALPN-01** (existing autocert path) | The only automatic path that needs no DNS credential |

**Detection** uses the API when a token is configured: query `GET /zones?name=`
for the host, then each parent label in turn up to the registrable domain
(`golang.org/x/net/publicsuffix`, already a dependency), and take the longest
active match. That finds partial-setup and subdomain zones. Without a token,
or if no zone matches, the gateway looks up the registrable domain's NS
records; names under `ns.cloudflare.com` mean "on Cloudflare, but this gateway
cannot act on it", which is reported, not acted on. A zone in `pending` status
is treated as not on Cloudflare, since its nameservers have not moved.

**Keys are ECC by default, everywhere.** Every certificate this record
obtains uses an ECDSA P-256 key: Origin CA is requested as `origin-ecc` and
chained to `builtin:cloudflare-origin-ca-ecc`, and the Let's Encrypt DNS-01
issuer generates a P-256 key for its CSR. RSA (`origin-rsa`, RSA-2048) is an
explicit choice under Advanced, for a client that cannot verify ECDSA, never a
default or a fallback. For the HTTP-01 path, autocert already obtains an ECDSA
certificate and fetches an RSA one only for a ClientHello that offers no
ECDSA signature scheme; a TLS 1.3 handshake always offers one, so with the
default `publish-tls13` option it serves ECDSA only.

The Origin CA private key is generated in the gateway and never leaves it;
Cloudflare receives only the CSR. Validity defaults to **365 days** with
renewal at 30 days remaining, not Cloudflare's 15-year default: a key that
leaks should stop working within a year, and renewal is automatic, so a short
life costs nothing.

**Let's Encrypt over DNS-01** is new code, because autocert has no DNS-01. It
uses the low-level `golang.org/x/crypto/acme` client that is already in the
tree (`AuthorizeOrder`, `DNS01ChallengeRecord`, `Accept`, `WaitOrder`,
`CreateOrderCert`) and the Cloudflare client below to write and delete the
`_acme-challenge` TXT record. The TXT record is removed whether the order
succeeds or fails. Renewal is at one third of the certificate's lifetime
remaining, read from the certificate rather than assumed to be 90 days,
because Let's Encrypt is shortening its lifetimes.

**The HTTP-01 path is the one that exists.** Publish sets
`RouteTLSConfig.acme_enabled`, which the host policy already honours, and then
calls the TLS manager's `GetCertificate` with a synthetic ClientHello for the
host inside the publish deadline. The certificate is issued during the publish
and the result says so, instead of "it will be issued on the first visit".
Before that, the plan checks that the host resolves to the gateway's public
address and that an entrypoint answers on port 80; a blocker names the record
to create. The check matters because a failed validation counts against Let's
Encrypt's failed-validation limit for the host.

### 2a. An automatic certificate on any route, not only a published one

The choice in section 2 is a capability of its own, `internal/domain/tls`
`CertificateResolver`, and publish is only one caller. `RouteTLSConfig` gains
a `certificate_source` field (new tag; `CERTIFICATE_SOURCE_UNSPECIFIED` keeps
today's behaviour, so existing routes are untouched). Set to `AUTO`, a route
created or edited on the Routes page, over REST or over gRPC gets exactly what
a published one gets:

1. Gateon takes the route's host from its rule (`router.HostFromRule`).
2. It looks the host's zone up on Cloudflare (section 2, Detection).
3. **On Cloudflare and proxied:** it generates a key, sends a CSR for that
   exact host (`app.example.com` or `dev.app.example.com`, never a wildcard
   the operator did not ask for) to `POST /certificates`, stores the result as
   a managed certificate (section 6) and attaches it to the route.
4. **Otherwise:** Let's Encrypt, DNS-01 through Cloudflare when the zone is on
   Cloudflare but the record is DNS-only, HTTP-01 through autocert when it is
   not on Cloudflare.

The route form shows a **Certificate: Automatic** choice next to "Choose a
certificate" and "Let's Encrypt (HTTP-01)", with the same one-line detection
the wizard shows ("example.com is on Cloudflare; Gateon will issue a
Cloudflare Origin CA certificate for app.example.com"). The certificate is
obtained when the route is saved, inside the same deadline as a publish, and a
failure leaves the route unsaved with the reason, rather than saving a route
that cannot complete a handshake. Changing the host in the rule obtains a new
certificate for the new host; the old managed certificate is revoked (Origin
CA) or left to expire (Let's Encrypt) once no route uses it.

`acme_enabled` keeps working exactly as it does and is what `ACME_HTTP01`
means; nothing migrates existing routes to `AUTO`.

### 2b. The service: protocols and health checks

**Protocols.** Publish creates HTTP-family services only, because a domain
name reaches an app through the `Host` header or SNI on the HTTPS entrypoint:

| Wizard choice | Target URL | `backend_type` | Default health check |
| :--- | :--- | :--- | :--- |
| HTTP | `http://host:port` | `http` | connect, or HTTP if a path is given |
| HTTPS | `https://host:port` | `http` | connect, or HTTP if a path is given |
| gRPC | `h2c://host:port` | `grpc` | gRPC `grpc.health.v1` |
| gRPC over TLS | `h2://host:port` | `grpc` | gRPC `grpc.health.v1` |
| GraphQL | `http(s)://host:port` | `graphql` | connect, or HTTP if a path is given |

WebSocket and server-sent events need no choice of their own; they are HTTP.
TCP and UDP are not offered: they have no host name to route on, need an
entrypoint of their own, and Cloudflare proxies them only through Spectrum, a
paid product. They stay on the Services and Listeners pages. For gRPC on a
proxied host, the plan reads the zone's gRPC switch (Network → gRPC) and, if
it is off or unreadable, warns that Cloudflare will not pass gRPC until it is
on; publish does not turn it on (zone-wide, as with the SSL mode).

**gRPC for devices and browsers on one domain.** When the protocol is gRPC
or gRPC over TLS, the wizard shows **Clients: Devices (native gRPC) and
browsers (gRPC-Web)**, on by default. It attaches the existing `grpcweb`
middleware (`internal/middleware/transform/grpcweb.go`) to the route, which
already does exactly this per request:

- a request with `Content-Type: application/grpc-web` (or `-text`, or the
  gRPC-WebSocket upgrade) from a browser is translated to native gRPC before
  it reaches the service, and the response is translated back;
- a native gRPC request from a device or another service passes through
  untouched (`next.ServeHTTP`), over HTTP/2.

The service only ever speaks native gRPC. The route is `type: grpc`, and the
entrypoint already offers `h2` in ALPN, so native clients negotiate HTTP/2.

Browsers send gRPC-Web cross-origin, so the middleware also answers CORS. Its
`grpc-web` preset allows every origin (`*`); publish does not use that
default. It sets the allowed origins to `https://<host>` and lets the operator
add the web app's origins (for example `https://www.example.com`), because a
gRPC API any website can call from a visitor's browser is not what the
operator asked for. Credentials stay off unless the operator turns them on,
and they cannot be on with `*` (the middleware already refuses that).

Limits the plan states: browsers can make unary and server-streaming calls
only, since gRPC-Web has no client or bidirectional streaming; and on a
proxied host, Cloudflare's gRPC switch matters only to the native clients,
because gRPC-Web is ordinary HTTPS to Cloudflare.

**An app that runs as a cluster.** A service already holds many targets,
weights, a load-balancing policy and a discovery source, and the wizard
exposes them rather than inventing a second model:

- **Instances, by IP.** The default and the only thing most operators
  fill in: a protocol, one shared port, and one IP per instance ("Add
  instance", or "Paste a list", one IP per line). The wizard builds each
  target URL from them (`http://10.0.0.12:8080`, `h2c://10.0.0.30:9090`), so
  nobody types a scheme. The plan connects to each and marks it reachable or
  not; some unreachable is a warning, none reachable is a warning that the
  route will answer 503 until one comes up.
- **More (collapsed).** Per-instance port and weight, only when instances
  differ; the service name; and **a service registry instead of IPs**, off
  by default, for apps whose instances change on their own: the service's
  `discovery_url` with the providers the gateway already has
  (`internal/discovery`): DNS A/AAAA, DNS SRV, Consul, etcd, Eureka and
  ZooKeeper. The plan resolves it once and shows what it found; the running
  service keeps re-resolving it. mDNS is supported by the service but not
  offered here: it only finds hosts on the gateway's own network segment, so
  it rarely fits an app published from a private network.
- **Load balancing**: Round robin (default), Least connections, Weighted round
  robin, or Intelligent, the policies `validate.go` accepts for HTTP services.
  Weighted round robin is preselected when the operator changes a weight.
- **Health per instance**: every address is checked on its own with the
  existing thresholds (2 failures out, 2 successes back), so one instance
  going down takes it out of rotation, not the app.

There is no session affinity in Gateon's load balancers today; an app that
needs sticky sessions keeps them in shared storage or a cookie of its own.
The plan says so when more than one address is configured. Adding affinity is
a separate decision for `net`, not part of publishing.

**Mutual TLS between Gateon and the service, without running a CA.** A
service can already be called over TLS with a client certificate
(`TlsClientConfig`: `cert_file`, `key_file`, `ca_file`, `server_name`, and
per-request identities, ADR 0014), but the operator has to create a CA, a
server certificate for every instance and a client certificate for Gateon,
and rotate them. Publish offers one switch under More, **"Encrypt and verify
traffic to the service (mutual TLS)"**, off by default:

1. **A private CA, once.** The first time it is used, Gateon creates an
   internal CA (ECDSA P-256, 10 years, name constraints limited to the
   service addresses it issues for), key encrypted with `GATEON_ENCRYPTION_KEY`
   in the managed-certificate table. It is used only between Gateon and its
   services: it is never offered as a trust anchor for client-facing TLS, and
   it never signs a certificate for a public name.
2. **Gateon's client certificate.** Issued from it, 30 days, renewed by the
   renewer at 10 days left, set as the service's `cert_file`/`key_file`. The
   service verifies Gateon with the CA certificate, so nothing else on the
   private network can call it.
3. **A server certificate per instance.** Issued for the instance's IP (an IP
   SAN; a name if the operator gave one), 1 year. The Done screen offers a
   download per instance with `server.crt`, `server.key` and `ca.crt`, plus
   copy-paste configuration for nginx, Caddy, Envoy, Go and Node that requires
   a client certificate signed by `ca.crt`. Gateon verifies the instance
   against the same CA (`ca_file`), never with `skip_verify`.
4. **The target becomes `https://`** (or `h2://` for gRPC), so the route,
   health checks and WebSocket upgrades all use the same identity.

The private key of an instance's certificate leaves Gateon once, in that
download, which the audit log records with the certificate's fingerprint; the
operator can re-issue (and the old one is listed as revoked in a CRL the
instance can fetch) at any time. Instance certificates expire after a year and
the dashboard warns 30 days ahead, because Gateon cannot install a renewal on
a server it does not run on. Automatic renewal on the instance needs an agent
or an ACME endpoint on Gateon, and is a follow-up, not part of this record.

An operator who already has a CA uploads its certificate and Gateon's client
key pair instead, exactly as on the Services page today.

This creates a trust anchor, so it needs `sec` sign-off as ADR 0086 requires
for built-in CAs, and it ships in phase 2.

**Health checks without `/healthz`.** The health check path is optional, and
the wizard leaves it empty. The service is saved with
`HEALTH_CHECK_TYPE_UNSPECIFIED` (Auto), which already checks each target by
opening a TCP connection when there is no path (`pkg/proxy/health_check.go`),
or by the standard gRPC health service for a gRPC target. So an app with no
health endpoint is checked by whether its port answers, which is what an
operator gets today on the Services page.

When the operator enters a path, the plan requests it once from the gateway.
An HTTP check counts any status below 500 as healthy, so a path that does not
exist (404) would pass and check nothing more than the connection; the plan
warns about a 404 and suggests leaving the path empty or entering the app's
real health endpoint. A 5xx or no answer is a warning too: the service would
start with every target out of rotation. Neither blocks publishing, because
the app may simply not be running yet.

### 3. What a profile creates

Middlewares are **shared, not per app**. Each profile reuses a named
middleware if one with that name and type exists (`publish-waf`,
`publish-security-headers`, `publish-ratelimit`, `publish-compress`) and
creates it with the current defaults otherwise, so ten published apps add
four middlewares, not forty. The plan says which are reused.

| Profile | Middlewares |
| :--- | :--- |
| `WEB_APP` | waf, security_headers, ratelimit, compress |
| `API` | waf, ratelimit |
| `MINIMAL` | none |

When the record is proxied and `restrict_to_cloudflare` is on, the route also
gets:

- an `ipfilter` middleware allowing only Cloudflare's published ranges,
  fetched once at publish time (`GetCloudflareIPs`) and stored in the
  middleware, where an operator can see and edit them; and
- a TLS option requiring a client certificate from
  `builtin:cloudflare-origin-pull-ca`, with Authenticated Origin Pulls turned
  on for the zone (same SSL and Certificates · Edit permission).

Together these mean the origin answers Cloudflare and nobody else, which is
the reason to proxy in the first place. The plan states the limit plainly:
zone-level origin pulls with Cloudflare's shared certificate prove the
connection came from Cloudflare, not from this account; a per-zone client
certificate is the stronger follow-up.

**TLS versions.** A published route, and a route whose certificate is
`AUTO`, uses one of two shared TLS options, created on first use like the
profile middlewares:

| Option | `min_tls_version` | `max_tls_version` | |
| :--- | :--- | :--- | :--- |
| `publish-tls13` | TLS1.3 | TLS1.3 | **default** |
| `publish-tls12` | TLS1.2 | TLS1.3 | for clients that cannot do 1.3 |

TLS 1.0 and 1.1 are not offered by the wizard, the publish API or the
automatic-certificate path: a request that names them is refused with
`InvalidArgument`. With 1.3 only, cipher suites are not configurable (Go fixes
the TLS 1.3 suites), so the option sets none; with 1.2 allowed, it uses the
gateway's existing ECDHE-AEAD list. The choice works for every certificate
source: Cloudflare connects to origins over TLS 1.3, and Let's Encrypt's
TLS-ALPN-01 validation negotiates 1.3. When the record is DNS-only and the
option is 1.3-only, the plan notes that browsers older than TLS 1.3 support
cannot connect, and that `publish-tls12` is the fix.

This is a default for what publish creates, not a new gateway-wide default:
existing routes, entrypoints and the global `min_tls_version` keep their
values, because changing a global default silently re-prices every install.

Publish **does not change global settings**. If `trust_cloudflare_headers` is
off for a proxied app, the plan warns that every client will appear as a
Cloudflare address and links to the setting; it does not flip it, because
that changes client identity for every route (invariant 8).

Publish **does not change zone-wide Cloudflare settings**. If the SSL mode is
`flexible` or `off`, the plan warns that the origin certificate will not be
checked and that `flexible` sends visitors' traffic to the origin unencrypted;
it does not set Full (strict), because that applies to every host in the zone,
including ones this gateway does not serve.

### 4. Order, failure and undo

There is no transaction across the stores, so publish orders its writes so
that nothing is reachable before everything it needs exists, and undoes its
own writes on failure:

1. **Certificate** (slowest, most likely to fail, nothing depends on it yet).
2. **Service.**
3. **Middlewares** (created ones only; reused ones are never touched).
4. **Route**, last among the gateway's objects, so traffic is not routed
   until the service, middlewares and certificate exist.
5. **DNS record**, last of all, so visitors are not sent to a host the gateway
   does not yet serve. An existing record is never overwritten: a record with
   a different target is a blocker, a matching one is `reuse`.

On failure, every object this call created is deleted in reverse order, an
Origin CA certificate it issued is revoked, and the result reports
`rolled_back` with the step that failed and the error, in words an operator
can act on: the permission or the record, never a raw API body. (This is the
management API answering its operator, not ADR 0106's refusal to a client.)
A rollback that
itself fails is reported per object, so nothing is left behind silently.

Publishes are serialised per host, and at most four run at once; a fifth is
refused with `ResourceExhausted`. Each publish has a deadline,
`GATEON_PUBLISH_TIMEOUT` (default 120 s on every tier), which bounds DNS-01
propagation waits.

Unpublish is not in this decision. It is a follow-up that removes what a
publish created, using the audit entry below to know which objects those were.

### 5. The Cloudflare credential

A new `GlobalConfig.cloudflare` block holds `api_token` as a stored secret,
write-only on every transport exactly as other global secrets are (ADR 0033),
and an optional `account_id` for verifying account-owned tokens. A reference
(`$env:GATEON_CLOUDFLARE_API_TOKEN`, `$vault:…`) is accepted. Writing it needs
the same administrator permission as the rest of the global security boundary
(ADR 0040).

The client is a small hand-written one in `internal/cloudflare` (six
endpoints), not `cloudflare-go`: the base URL is the constant
`https://api.cloudflare.com/client/v4`, never configurable, so the token
cannot be sent anywhere else; every call has a 10 s timeout and its response
body is capped at 1 MiB; a 429 is honoured with `Retry-After` and not retried
past the publish deadline. Nothing logs the token or the
`Authorization` header.

The dashboard asks for a **custom token scoped to specific zones** with:

| Permission | Used for |
| :--- | :--- |
| Zone · Zone · Read | finding the zone, its type and status |
| Zone · Zone Settings · Read | reading the SSL mode to warn about it |
| Zone · DNS · Edit | reading and creating the host's record; DNS-01 TXT records |
| Zone · SSL and Certificates · Edit | issuing and revoking Origin CA certificates; Authenticated Origin Pulls |

Each is optional: a missing one narrows what `AUTO` can choose, and the plan
says which permission would have allowed what. Cloudflare's verify endpoint
reports whether a token is active, not what it may do, so "Test token" checks
that it is active and can read zones; edit permissions are discovered when a
plan reads the zone, and a 403 at apply time rolls back and names the
permission.

### 6. Managed certificates

A new table, `managed_certificates`, through storm (ADR 0111), records each
certificate the gateway obtained itself: hosts, issuer (`cloudflare_origin_ca`
or `acme_dns01`), Cloudflare zone and certificate ids, `not_after`,
`renew_after`, last attempt and last error, and the PEM chain and private key,
the key encrypted with the existing `enc:` scheme (`GATEON_ENCRYPTION_KEY`).
Autocert's HTTP-01 certificates stay in autocert's cache as today.

The database is the source of truth so that replicas share one certificate:
each node writes the chain and key to `certs/managed/` in its data directory
(0600, directory 0700) when the table changes, and the `Certificate` entry
points there, so the handshake path reads certificates exactly as it does now.

One renewer goroutine, started with the server's context and stopped with it,
wakes hourly with jitter and renews at most four certificates per pass. With
Redis it takes a lock so one replica renews; without Redis there is one node.
A renewal failure is a diagnostic and an alert (`alerting`), and the
certificate keeps being served until it expires; it is never dropped early.

`ListManagedCertificates` (paginated) shows them on every transport, and the
Certificates page marks a managed certificate as such with its issuer and
renewal date.

### 7. Every transport

| | gRPC / Connect | REST | Dashboard |
| :--- | :--- | :--- | :--- |
| Plan | `PlanPublish` | `POST /v1/publish/plan` | wizard, as the operator types |
| Apply | `Publish` | `POST /v1/publish` | wizard, Publish button |
| Credential | `UpdateGlobalConfig` (`cloudflare`) | `PUT /v1/global` | Settings → Cloudflare |
| Token test | `TestCloudflareToken` | `POST /v1/cloudflare/test` | Settings → Cloudflare, Test |
| Certificates | `ListManagedCertificates` | `GET /v1/certs/managed` | Certificates page |

All transports call the same `publish.Service`. Publish needs write on
routes, services, middlewares and certificates; it checks all four before it
plans, so an operator who could not have built the pieces by hand cannot build
them this way either. Each apply writes one audit entry listing every object
created or reused, every Cloudflare change, and the certificate fingerprint,
never key material (ADR 0060).

### 8. The dashboard

A **Publish app** action on the Routes page and in the Overview quick
actions opens a lazy-loaded drawer (its own chunk; nothing in the initial
bundle):

1. **Domain.** The host. As soon as it is a valid name the drawer plans, and
   shows the detection as one line: "example.com is on Cloudflare (full
   setup, active). Certificate: Cloudflare Origin CA." or "example.com is
   not on Cloudflare (ns1.example.net). Certificate: Let's Encrypt." A
   missing token shows the permissions table and a link to Settings.
2. **Service.** New service (address, protocol, name, health check path,
   more addresses or a discovery source for a cluster, load-balancing policy;
   the drawer checks each address is reachable)
   or an existing service, shown with its addresses, health and the routes
   already using it and marked `reuse`. Then the path on the domain and the
   profile (Web app / API / Minimal). An **Advanced** section holds the certificate source,
   TLS versions (1.3 only, the default, or 1.2 and 1.3), DNS record, proxied,
   restrict-to-Cloudflare and entrypoint overrides.
3. **Review.** The plan's steps as a list, each with create / reuse / skip and
   its target ("Create DNS record app.example.com A 203.0.113.4, proxied"),
   warnings above, blockers disabling Publish.
4. **Result.** Each step with its outcome, links to the created route,
   service and certificate, or what failed and what was rolled back.

Every step has loading, empty and error states; no Cloudflare error body or
status code is shown raw.

## Consequences

- The common case is one form. Everything it creates is visible and editable
  where it always was; nothing about routing, middleware chains or the
  handshake path changes, so the request path is untouched (no `perf` or
  `mem` budget is spent per request).
- The gateway now holds a credential that can change DNS and issue
  certificates for the zones it is scoped to. The token is write-only,
  scope-limited by the operator, sent to one fixed host, and every change it
  makes is audited.
- The gateway may now **create DNS records**. It never edits or deletes one it
  did not create, never overwrites, and does so only after the operator
  reviewed that exact step.
- DNS-01 brings back what the 2026-08-30 removal said required a different
  ACME client, without replacing autocert: autocert keeps HTTP-01 and
  TLS-ALPN-01, and the new issuer handles DNS-01 for Cloudflare zones only.
  Other DNS providers are out of scope.
- New tunables, each with an environment variable and the same default on
  every tier: `GATEON_PUBLISH_TIMEOUT` (120 s),
  `GATEON_CLOUDFLARE_API_TOKEN` (reference target, unset),
  `GATEON_MANAGED_CERT_ORIGIN_VALIDITY_DAYS` (365),
  `GATEON_MANAGED_CERT_RENEW_BEFORE_DAYS` (30 for Origin CA).
- Compatibility (ADR 0102): the migration only adds a table, and the proto
  only adds fields and messages at new tags. The latest release must still
  start on a global configuration that carries a `cloudflare` block it does
  not know; `make check-compat` proves that rather than this record assuming
  it.
- The new domain package and the Cloudflare client each stay under ten files.

## Phasing

1. **Phase 1.** Cloudflare credential and token test; detection; the
   automatic certificate on any route (section 2a); plan and publish for the Origin CA and existing HTTP-01 paths; DNS record creation;
   shared profile middlewares; restrict-to-Cloudflare; managed certificate
   table and Origin CA renewal; the wizard.
2. **Phase 2.** Mutual TLS to services through Gateon's private CA; Let's Encrypt over DNS-01 through Cloudflare, which lets a
   DNS-only host get a certificate when the gateway has no inbound port 80,
   and opens the door to wildcard certificates.
3. **Phase 3, to decide separately.** A gateway on a private network with no
   inbound port at all cannot be reached by Cloudflare's proxy either; it
   needs Cloudflare Tunnel (`cloudflared`). Running a tunnel connector inside
   Gateon is a large dependency and a new trust boundary and gets its own ADR.

## Alternatives considered

- **An "app" entity that owns its route, service and middlewares.** Rejected:
  two places to edit one route, and the second is the one that drifts.
- **`cloudflare-go` v7.** A large generated SDK for six endpoints, with a
  configurable base URL. A small client with a fixed host and capped
  responses is easier to review than to trust.
- **Replacing autocert with `lego` or `certmagic`.** `certmagic` replaces the
  TLS manager; `lego` brings a dependency tree sized for a hundred DNS
  providers. `x/crypto/acme`, already in the tree, does DNS-01.
- **Detection by NS records only.** Misses partial-setup zones and cannot
  tell whether the gateway can act; kept as the fallback evidence.
- **Origin CA for every Cloudflare zone.** Breaks every DNS-only host with a
  browser warning.
- **Setting the zone to Full (strict) automatically.** Zone-wide; it would
  change hosts this gateway does not serve.
- **An asynchronous publish job with polling.** A state table and a poller
  for an operation an operator runs and watches; a synchronous call with a
  deadline and a per-step result is enough.
- **The 15-year Origin CA default.** A leaked key would be good for fifteen
  years, and nothing notices when it finally expires.

Driver: `arch` · Challenger: `sec`. Consulted: `api`, `ux`, `net`, `ops`.

## Phase 1 as built

Where the build differs from the decision above, the build is what holds.

- **Booleans default to the safe answer by being false.** Proto3 cannot tell
  an unset `bool` from `false`, so a field that defaults to on is spelled as
  its opposite: `skip_dns_record`, `dns_only`, `allow_any_source` and
  `grpc_web_disabled` replace `create_dns_record`, `proxied`,
  `restrict_to_cloudflare` and `grpc_web`. A client that sends nothing gets the
  record created, proxied, restricted to Cloudflare, with gRPC-Web on.
- **Restricting to Cloudflare uses Authenticated Origin Pulls, not an IP
  filter.** The route's TLS option requires Cloudflare's origin-pull client
  certificate, and publish turns Authenticated Origin Pulls on for the zone.
  The check happens in the TLS handshake, before any request is read, and
  does not depend on a list of Cloudflare's ranges staying current or on how
  the client address is resolved. Its limit is the same as the IP filter's:
  zone-level origin pulls use a certificate Cloudflare presents for every
  customer, so it proves the connection came through Cloudflare, not through
  this zone. A per-zone certificate closes that and belongs with phase 2.
  Adding the client authority is an admin-only step, because
  `tls.client_authorities` is a Boundary field.
- **The restriction applies only to a zone on Cloudflare.** A domain served by
  another DNS provider is never behind Cloudflare, so "accept only Cloudflare"
  would make it unreachable; the plan drops the restriction there instead of
  blocking. Found by running the wizard against a real gateway.
- **DNS-01 is phase 2.** A host that is on Cloudflare but DNS-only, or not on
  Cloudflare, gets Let's Encrypt over HTTP-01, so port 80 must reach the
  gateway. The plan says so as a warning.
- **Section 2a is `publish.RouteCertificates`, not `internal/domain/tls`.**
  The route service finds a `CertificatePreparer` among its save guards and
  calls it before the route is stored, with a function to finish or undo
  afterwards. Issuing needs the Cloudflare client, the zone detector and the
  managed-certificate store, which publish already holds, and a second home for
  them would duplicate a domain. Automatic picks Origin CA when the zone is on
  Cloudflare, the token can see it, and the host's record exists and is
  proxied; otherwise HTTP-01. HTTP-01 on a route is obtained on the first
  visit, as `acme_enabled` always was; the save does not wait for it.
- **Saving an automatic route needs the right to add certificates.** Write on
  routes is not enough: issuing a certificate also needs write on certificates
  and on the global configuration, the same as the Certificates page. When a
  route leaves a host, its managed certificate is released and revoked only if
  no other route still uses it.
- **`CertificateSource` lives in `common.proto`**, because routes and publish
  both use it.
- **`ListManagedCertificates`** (gRPC and `GET /v1/certs/managed`, read on
  certificates) lists what the gateway renews for itself, without keys.
- **Zone detection shows on the Review step, not as the domain is typed.**
  The plan that detects the zone also needs the service, so the wizard asks for
  both and then shows the result once, with the steps it will take.
- **The existing forms follow the wizard rather than being replaced by it.**
  The route form offers the same three certificate choices in the wizard's
  words; a new route still defaults to choosing a certificate, because
  Automatic needs a host in the rule and the right to add certificates. The
  service form accepts a pasted list of instance addresses with a shared port,
  read by the same helpers as the wizard.

## Phase 2: mutual TLS as built

Where the build differs from the "Mutual TLS between Gateon and the service"
section above, the build is what holds. Driver `arch`, Challenger `sec`.

- **The CA is P-384, path length 0, with no name constraints.** P-384 because
  it lives ten years and cannot be rolled without reinstalling `ca.crt` on
  every instance; leaves stay P-256, cheaper in every handshake and replaced
  within a year. Name constraints were dropped: the CA is created before the
  instances it will sign for are known, and a constraint naming no address
  would refuse them all. Its reach is limited instead by path length 0 (it can
  sign no CA), by key usage (the gateway's certificate is client-only, an
  instance's server-only, so neither can stand in for the other), and by
  being trusted only as the `ca_file` of a service with mutual TLS on, never
  for client-facing TLS.
- **The CA lives in its own table, `service_ca`, not among the managed
  certificates** (migration 76, SQLite and Postgres), so the sync that writes
  every managed certificate to disk never writes the CA's key. The key is
  stored encrypted, and the CA is not created at all without
  `GATEON_ENCRYPTION_KEY`: `EncryptIfKeySet` returns plaintext when there is
  no key, so `config.EncryptStrict` refuses instead. Replicas creating it at
  once end with the same CA.
- **The gateway's certificate is a managed certificate**, issuer
  `gateon_service_client`, one per gateway under a fixed id, 30 days, renewed
  by the existing renewer with ten days left. The renewer now sends each
  certificate to the issuer that signed it; a renewal never creates a CA, and
  a route never releases this certificate. It names the gateway by the URI
  `urn:gateon:service-client`, so an instance can accept the gateway and not
  merely anything the CA signed; the install examples check it.
- **Gateon checks the revocation list itself, and fails closed.** Each
  service's backend TLS names the CA's list (`crl_file`, new in
  `TlsClientConfig`), re-read when it changes; an instance whose certificate
  is on it is refused, and every instance is refused once the list is past
  its next update. The list lives seven days and is re-signed with four left,
  revoking and re-signing in one transaction with the CA row locked, so two
  replicas revoking at once cannot each sign a list that leaves out the
  other's revocation. Every node writes the CA and the list from the database
  each minute, so a revocation made on one replica is refused by the others
  within a minute. The decision above had the instance fetch the list; it is
  the gateway that needs it, because the gateway is what connects to a
  revoked instance.
- **The gateway's client certificate also reloads when it changes**, checked
  at most every ten seconds without a lock on the request path, and a
  half-written pair keeps the previous one.
- **An instance certificate is issued on the Services page, not on the Done
  screen,** because a publish should not hold a key it hands out, and because
  instances are added and replaced after publishing. It is issued only for one
  of the service's own target addresses, at most 512 per service over its
  life, revoked ones included; its key is returned once and kept nowhere, and
  the audit names it by serial and fingerprint. The examples are nginx and Go;
  the others are left to their own documentation.
- **Turning it on is one operation on every transport**:
  `SetServiceMutualTLS`, `IssueServiceInstanceCertificate`,
  `RevokeServiceInstanceCertificate` and `ListServiceInstanceCertificates`,
  over gRPC, Connect and `PUT /v1/services/{id}/mtls`,
  `GET|POST /v1/services/{id}/certificates` and
  `DELETE /v1/services/{id}/certificates/{serial}`. Changing it needs write on
  services and on certificates; listing, read on services. Publishing takes
  `mutual_tls` for a new service with a list of instances, as a plan step that
  a failure undoes with the rest; a reused service or one found through a
  registry is refused.
- **Turning it off stops presenting the gateway's certificate and keeps
  checking the instances against the CA,** because they still serve
  certificates it signed. Going back to plaintext is a change to the targets
  that the operator makes.
- **TCP and UDP services are refused**: they forward bytes and have no backend
  TLS.
- **No expiry warning for instance certificates yet.** The list shows each
  instance's expiry; a dashboard warning 30 days ahead is a follow-up.

## Phase 2: DNS-01 and the zone's origin-pull certificate as built

Driver: `arch` · Challenger: `sec`.

- **Automatic means DNS-01 for a host that is DNS-only on a Cloudflare zone
  the token can act on**, in the wizard and on a route's Automatic
  certificate. It used to mean HTTP-01, which a gateway on a private network
  cannot answer. A host off Cloudflare, or on a zone the token cannot see,
  still gets HTTP-01. A route already on HTTP-01 keeps it when saved
  unchanged; one switched to DNS-01 explicitly is not treated as covered by
  its HTTP-01 certificate.
- **The DNS-01 issuer is `managedcert.ACMEDNS01Issuer`**, on
  `x/crypto/acme`. It writes `_acme-challenge.<host>` as a TXT record through
  the saved token, waits up to 60 seconds to see it through 1.1.1.1 (best
  effort: the CA asks Cloudflare's own nameservers), answers, and removes the
  record on a context of its own, so a cancelled order still removes it. It
  writes a record only for a host the certificate was asked for: an
  authorization for any other name is refused before the zone is touched.
- **One ACME account.** The issuer uses the account key autocert keeps in its
  cache (`acme_account+key`), and creates it there when there is none, so
  the HTTP-01 and DNS-01 certificates share one account at the CA and, with
  Redis, across replicas.
- **Renewal is read from the certificate**: at a third of its lifetime left.
  The certificate is a managed certificate with issuer `acme_dns01`, renewed
  by the existing renewer through `ByIssuer`; it is not revoked when a route
  stops using it, it expires.
- **The zone's own origin-pull certificate is signed by a second private CA,**
  `Gateon Cloudflare origin-pull CA`, kept as a second row of `service_ca`
  (id `cloudflare-origin-pull`), so the table needed no migration. It signs
  only origin-pull certificates (client authentication, a URI naming the
  zone, a year), and the service CA signs only for services, so neither's
  certificate passes where the other's is expected; a test proves that with
  handshakes, and that another gateway's origin-pull CA is refused too. Its
  key is sealed with `GATEON_ENCRYPTION_KEY`; without one, publishing keeps
  the shared check and says why.
- **Publishing behind Cloudflare uploads one certificate per zone**
  (`POST /zones/{id}/origin_tls_client_auth`, with its key, which Cloudflare
  needs to present it), waits until Cloudflare reports it active, and only
  then turns Authenticated Origin Pulls on. The route's TLS option is
  `publish-tls13-cloudflare-zone` (or `-tls12-`), whose client authority
  trusts the gateway's origin-pull CA. Every node writes that CA as
  `origin-pull-ca.crt` beside the service CA.
- **The zone's routes move with it.** Once the zone presents its own
  certificate, Cloudflare stops presenting the shared one there, so a route in
  the zone that used `publish-tls1x-cloudflare-only` moves to the matching
  zone option in the same publish, keeping its TLS versions; a failure puts it
  back. A client authority made by hand that trusts the shared certificate is
  named in a warning. Routes elsewhere are not touched.
- **Renewal replaces, then removes.** The renewer renews the zone's
  certificate 30 days before it expires; the issuer returns only once the new
  upload is active, and the renewer then deletes the upload it replaced. An
  upload that never turns active is deleted and the renewal fails, so the
  presented certificate is never removed before its successor is presented.
  The key is never written to a node's disk.

