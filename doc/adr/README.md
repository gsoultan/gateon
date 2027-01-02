# Architecture Decision Records (ADRs)

This directory captures the significant architectural decisions for Gateon. Each
record is immutable once accepted; superseding decisions are added as new ADRs that
reference the ones they replace.

ADRs follow a lightweight [MADR](https://adr.github.io/madr/)-style format:
**Context → Decision → Consequences**, plus status and alternatives.

## Index

| ADR | Title | Status |
|-----|-------|--------|
| [0001](./0001-layered-architecture.md) | Layered, domain-oriented architecture | Accepted |
| [0002](./0002-middleware-package-refactor.md) | Staged refactor of `internal/middleware` into cohesive subpackages | Accepted (staged) |
| [0003](./0003-config-store-interfaces.md) | Per-domain `Store` interfaces over a single mega-store | Accepted |
| [0004](./0004-waf-engine-replacement.md) | Replace the Coraza WAF engine with gwaf | Accepted |
| [0005](./0005-session-lifecycle-and-first-run-trust.md) | Session lifecycle and first-run trust | Accepted |
| [0006](./0006-transport-neutral-authorization.md) | Transport-neutral authorization for the management API | Accepted |
| [0007](./0007-xdp-attach-mode-and-the-tc-ingress-hook.md) | XDP attach mode and the TC ingress hook | Accepted; TC parts superseded by 0017 |
| [0008](./0008-response-inspection-must-control-its-own-encoding.md) | Response inspection must control its own content encoding | Accepted |
| [0009](./0009-authenticated-ha-heartbeats.md) | Authenticated HA heartbeats and gossip | Accepted |
| [0010](./0010-package-size-ratchet.md) | The package-size limit is a ratchet, not a wall | Accepted |
| [0011](./0011-reputation-is-scoped-to-a-network.md) | A reputation score belongs to a browser on a network, not to a browser | Accepted; class amended by 0024 |
| [0012](./0012-session-revocation-propagates-but-expiry-guarantees.md) | Session revocation propagates over Redis, but expiry is what guarantees it | Accepted |
| [0013](./0013-fingerprint-identity-is-its-own-package.md) | Fingerprint identity is its own package | Accepted |
| [0014](./0014-backend-client-identity-is-the-gateways-choice.md) | The backend client identity is the gateway's choice | Accepted |
| [0015](./0015-cors-is-decided-per-route.md) | CORS is decided per route, and a backend's own policy wins | Accepted |
| [0016](./0016-per-route-state-is-keyed-by-route-id.md) | Per-route state is keyed by the route's ID; its name is a label | Accepted |
| [0017](./0017-ebpf-falls-back-to-tc-on-its-own.md) | eBPF falls back to the TC hook on its own, and the TC hook enforces what it claims | Accepted |
| [0018](./0018-ebpf-privileges-are-capabilities.md) | eBPF privileges are capabilities, and a container gets them as uid 0 | Accepted |
| [0019](./0019-the-service-runs-as-its-own-account.md) | The packaged service runs as its own account, not root | Accepted |
| [0020](./0020-the-kernel-filters-ipv6-too.md) | The kernel filters IPv6 too | Accepted |
| [0021](./0021-first-run-setup-requires-a-token.md) | First-run setup requires a one-time token | Accepted |
| [0022](./0022-traces-are-archived-an-hour-at-a-time.md) | Traces are archived an hour at a time, in files named for the hour | Accepted |
| [0023](./0023-the-trace-archive-has-a-directory-per-node.md) | The trace archive has a directory per node, and every node reads them all | Accepted |
| [0024](./0024-a-reputation-score-belongs-to-what-a-client-cannot-vary.md) | A reputation score belongs to what a client cannot vary per request | Accepted |
| [0025](./0025-a-finding-limits-an-address-only-for-harmful-traffic-and-only-when-it-repeats.md) | A finding limits an address only for harmful traffic, and only when it repeats | Accepted |
| [0026](./0026-a-fingerprint-block-belongs-to-a-client-build-on-one-network.md) | A fingerprint block belongs to a client build on one network | Accepted |
| [0027](./0027-no-credential-means-nobody-unless-the-base-handler-waives-it.md) | No credential means nobody, unless the base handler waived it | Accepted |
| [0028](./0028-stored-secrets-are-write-only.md) | Stored secrets are write-only | Accepted |
| [0029](./0029-an-address-is-shunned-only-for-more-attacking-builds-than-an-office-has.md) | An address is shunned only for more attacking client builds than an office has | Accepted |
| [0030](./0030-challenges-are-their-own-package.md) | Challenges are their own package | Accepted |
| [0031](./0031-an-automatic-shun-lapses-and-a-repeat-lasts-longer.md) | An automatic shun lapses, and a repeat lasts longer | Accepted |
| [0032](./0032-every-entrypoint-is-capped-and-refuses-blocked-addresses.md) | Every entrypoint is capped, and every entrypoint refuses a blocked address | Accepted |
| [0033](./0033-middleware-secrets-are-write-only.md) | Middleware secrets are write-only | Accepted |
| [0034](./0034-a-middleware-resolves-only-the-secret-references-the-host-allows.md) | A middleware resolves only the secret references the host allows | Accepted |
| [0035](./0035-the-kernel-enforces-the-same-exemption-as-the-data-path.md) | The kernel shun map enforces the same exemption as the data path | Accepted |
| [0036](./0036-a-block-reaches-open-l4-sessions-and-a-per-address-connection-cap.md) | A block reaches open L4 sessions, and every entrypoint caps connections per source address | Accepted |
| [0037](./0037-a-manual-block-may-expire-and-a-fingerprint-is-stable.md) | A manual block may expire, and an API-key fingerprint is stable | Accepted |
| [0038](./0038-binding-a-credential-injecting-middleware-to-a-route-needs-admin.md) | Binding a credential-injecting middleware to a route needs an administrator | Accepted |
| [0039](./0039-the-second-sign-in-step-proves-the-first.md) | The second sign-in step proves the first | Accepted |
| [0040](./0040-the-security-boundary-in-global-settings-needs-an-administrator.md) | The security boundary in the global settings needs an administrator | Accepted |
| [0041](./0041-the-dashboard-session-stays-with-the-dashboard.md) | The dashboard session stays with the dashboard | Accepted |
| [0042](./0042-a-stream-is-what-the-server-answered-and-every-listener-bounds-what-a-client-holds.md) | A stream is what the server answered, and every listener bounds what one client can hold | Accepted |
| [0043](./0043-a-setting-that-saves-does-what-it-says-or-is-refused.md) | A setting that saves does what it says, or is refused | Accepted |
| [0044](./0044-a-waf-geo-or-reputation-switch-does-what-it-says.md) | A WAF, geo or reputation switch does what it says, or says why not | Accepted |
| [0045](./0045-a-challenge-proves-work-not-a-human.md) | A challenge proves work, not a human | Accepted |
| [0046](./0046-auth-cors-and-client-identity-settings-do-what-they-say.md) | Auth, CORS and client-identity settings do what they say, or are refused | Accepted |
| [0047](./0047-a-backend-the-dashboard-shows-is-a-backend-the-gateway-checks.md) | A backend the dashboard shows is a backend the gateway checks, weighs and reports truthfully | Accepted |
| [0048](./0048-a-dashboard-number-is-computed-from-what-runs-or-not-shown.md) | A dashboard number is computed from what runs, or not shown | Accepted |
| [0049](./0049-a-gateway-that-cannot-do-its-job-says-so-and-its-telemetry-cannot-take-it-down.md) | A gateway that cannot do its job says so, and its telemetry cannot take it down | Accepted |
| [0050](./0050-machines-get-a-scoped-token-and-a-stranger-cannot-lock-the-owner-out.md) | Machines get a scoped token, the audit log is kept and checked, and a stranger cannot lock the owner out | Accepted |
| [0051](./0051-management-credentials-never-enter-the-data-plane.md) | Management credentials never enter the data plane | Accepted |
| [0052](./0052-the-gateway-never-proxies-to-its-own-management-listener.md) | The gateway never proxies to its own management listener | Accepted |
| [0053](./0053-what-a-stranger-can-make-the-gateway-spend-on-sign-in-is-bounded.md) | What a stranger can make the gateway spend on sign-in is bounded, per client and in total | Accepted |
| [0054](./0054-a-block-lookup-waits-a-deadline-not-the-database.md) | A block lookup waits a deadline, not the database | Accepted |
| [0055](./0055-a-penalty-lands-only-on-the-client-that-did-the-thing.md) | A penalty lands only on the client that did the thing, and only for evidence | Accepted |
| [0056](./0056-replicas-of-one-gateway-share-one-identity.md) | Replicas of one gateway share one identity, and the chart runs one replica until they share their settings | Accepted |
| [0057](./0057-setup-keeps-what-the-configuration-decided.md) | Setup keeps what the configuration already decided, an administrator can reset another account's second factor, and audit verification says what it cannot see | Accepted |
| [0058](./0058-a-block-in-force-is-enforced-without-a-lookup.md) | A block in force is enforced without a lookup, and an IPv6 client is its /64 | Accepted |
| [0059](./0059-a-request-the-gateway-let-through-is-not-evidence-against-its-client.md) | A request the gateway let through is not evidence against its client | Accepted |
| [0060](./0060-what-the-gateway-records-never-carries-a-credential.md) | What the gateway records never carries a credential | Accepted |
| [0061](./0061-feeds-are-bounded-and-trusted-and-a-busy-gateway-logs-at-a-bounded-rate.md) | Feeds are bounded and trusted, and a busy gateway logs at a bounded rate | Accepted |
| [0062](./0062-what-the-gateway-sends-is-what-it-decided.md) | What the gateway sends is what it decided: framing, paths, streams, passes and listeners | Accepted |
| [0063](./0063-what-the-dashboard-points-to-can-be-made-and-what-it-reports-is-true.md) | What the dashboard points to can be made, and what it reports is true | Accepted |
| [0064](./0064-a-route-says-whether-it-streams-and-the-global-waf-can-switch-a-family-off.md) | A route says whether it streams, and the global WAF can switch a family off | Accepted |
| [0065](./0065-the-published-image-is-the-release-tarballs-binary.md) | The published image is the release tarball's binary | Accepted |
| [0066](./0066-expired-security-threats-and-audit-entries-are-archived-before-they-are-deleted.md) | Expired security threats and audit entries are archived before they are deleted | Accepted |
| [0067](./0067-the-dashboard-reads-the-database-only-while-someone-is-watching.md) | The dashboard reads the database only while someone is watching | Accepted |
| [0068](./0068-the-dashboard-takes-its-look-from-one-theme-and-one-page-header.md) | The dashboard takes its look from one theme and one page header | Accepted |
| [0069](./0069-the-waf-inspects-a-bounded-number-of-large-bodies-at-once.md) | The WAF inspects a bounded number of large bodies at once | Accepted |
| [0070](./0070-a-language-model-narrates-the-local-analysis-and-never-replaces-it.md) | A language model narrates the local analysis and never replaces it | Accepted |
| [0071](./0071-a-request-cannot-exempt-its-own-body-from-the-waf.md) | A request cannot exempt its own body from the WAF | Accepted |
| [0072](./0072-a-credential-route-forwards-its-requests-only-where-an-admin-chose.md) | A credential route forwards its requests only where an administrator chose | Accepted |
| [0073](./0073-brotli-encoders-are-bounded-in-cost-and-count-and-the-dashboard-is-served-precompressed.md) | Brotli encoders are bounded in cost and count, and the dashboard is served precompressed | Accepted |
| [0074](./0074-schema-validation-decodes-a-bounded-body-a-bounded-number-of-times-at-once.md) | Schema validation decodes a bounded body, a bounded number of times at once | Accepted |
| [0075](./0075-an-http-connection-through-a-tcp-entrypoint-holds-its-slot-until-it-closes.md) | An HTTP connection through a TCP entrypoint holds its slot until it closes | Accepted |
| [0076](./0076-a-management-stream-is-re-authorized-while-it-is-open.md) | A management stream is re-authorized while it is open | Accepted |
| [0077](./0077-the-gateway-never-proxies-to-cloud-instance-metadata.md) | The gateway never proxies to cloud instance metadata | Accepted |
| [0078](./0078-a-route-wafs-audit-log-stays-in-the-audit-directory.md) | A route WAF's audit log stays in the audit directory | Accepted |
| [0079](./0079-a-reputation-score-refuses-the-address-that-earned-it-before-its-network.md) | A reputation score refuses the address that earned it before its network | Accepted |
| [0080](./0080-a-global-change-is-applied-whoever-stores-it.md) | A global change is applied whoever stores it | Accepted |
| [0081](./0081-the-database-serves-the-gateway-not-its-own-bookkeeping.md) | The database serves the gateway, not its own bookkeeping | Accepted |
| [0082](./0082-one-switch-archives-every-log-on-retention.md) | One switch archives every log on retention | Accepted |
| [0083](./0083-the-kernel-is-shielded-from-handshakes-the-waf-never-sees.md) | The kernel is shielded from handshakes the WAF never sees | Accepted |
| [0084](./0084-a-tcp-route-enforces-the-ip-filter-it-lists.md) | A TCP route enforces the IP filter it lists | Accepted |
| [0085](./0085-a-gateway-learns-of-a-new-release-from-a-signed-list.md) | A gateway learns of a new release from a signed list | Accepted |
| [0086](./0086-cloudflare-ca-certificates-are-built-in.md) | Cloudflare's CA certificates are built in | Accepted |
| [0087](./0087-a-root-helper-installs-what-the-gateway-verified.md) | A root helper installs what the gateway verified, and puts the old binary back | Accepted |
| [0088](./0088-every-account-signs-in-with-a-second-factor.md) | Every account signs in with a second factor | Accepted |
| [0090](./0090-clamav-on-the-host-is-an-administrators-decision.md) | ClamAV on the host is an administrator's decision | Accepted |
| [0091](./0091-uploads-are-scanned-on-scanner-workers.md) | Uploads are scanned on scanner workers | Accepted (staged) |
| [0092](./0092-listening-sockets-stay-open-across-a-restart.md) | Listening sockets stay open across a restart | Accepted |
| [0093](./0093-built-in-waf-rules-take-their-detection-from-gwaf.md) | Built-in WAF rules take their detection from gwaf | Accepted |
| [0094](./0094-a-header-only-infrastructure-sends-is-not-taken-from-a-client.md) | A header only infrastructure sends is not taken from a client | Accepted |
| [0095](./0095-a-route-is-checked-against-the-api-it-publishes.md) | A route is checked against the API it publishes | Accepted |
| [0096](./0096-websocket-messages-are-judged-before-the-backend-reads-them.md) | WebSocket messages are judged before the backend reads them | Accepted |
| [0097](./0097-the-gateway-keeps-a-sample-of-forwarded-requests-for-tuning.md) | The gateway keeps a sample of forwarded requests for tuning | Accepted |
| [0098](./0098-settings-are-not-synced-from-git.md) | Settings are not synced from Git | Accepted |
| [0099](./0099-a-takeover-is-noticed-off-the-host-and-recoverable-from-it.md) | A takeover is noticed, recorded off the host, and recoverable from it | Accepted |
| [0100](./0100-a-connection-earns-its-place-before-it-holds-one.md) | A connection earns its place before it holds one | Accepted |
| [0101](./0101-a-shutdown-answers-the-connections-it-had-accepted.md) | A shutdown answers the connections it had accepted | Accepted |
| [0102](./0102-the-last-release-upgrades-to-this-build-and-back.md) | The last release upgrades to this build and back | Accepted |
| [0103](./0103-a-route-drafts-its-own-api-document-from-the-shape-of-its-traffic.md) | A route drafts its own API document from the shape of its traffic | Accepted |
| [0104](./0104-a-second-opinion-is-asked-after-the-request-is-answered.md) | A second opinion is asked after the request is answered | Accepted |
| [0105](./0105-an-operator-rolls-an-upgrade-back-and-postgresql-is-dumped-first.md) | An operator rolls an upgrade back, and PostgreSQL is dumped first | Accepted |
| [0106](./0106-a-refusal-tells-the-client-nothing-it-can-act-on.md) | A refusal tells the client nothing it can act on | Accepted |
| [0107](./0107-the-request-that-passed-after-a-search-is-recorded.md) | The request that passed after a search is recorded | Accepted |
| [0108](./0108-a-crawler-is-who-its-vendor-says-it-is.md) | A crawler is who its vendor says it is | Accepted |
| [0109](./0109-a-fake-crawler-is-answered-with-a-maze.md) | A fake crawler can be answered with a maze | Accepted |
| [0110](./0110-a-learned-model-judges-behind-the-advisory-worker.md) | A learned model judges behind the advisory worker | Accepted |
| [0111](./0111-the-database-is-reached-through-storm-one-table-at-a-time.md) | The database is reached through storm, one table at a time | Accepted (staged) |
| [0112](./0112-the-waf-audit-log-holds-what-matched-and-has-a-size.md) | The WAF audit log holds what matched, and has a size | Accepted |
| [0113](./0113-traces-are-written-in-large-blocks.md) | Traces are written in large blocks | Accepted |
| [0114](./0114-a-repeated-refusal-is-one-counted-row.md) | A repeated refusal is one counted row | Accepted |
| [0115](./0115-an-app-is-published-in-one-step-and-its-zone-chooses-the-certificate.md) | An app is published in one step, and its zone chooses the certificate | Proposed |
| [0116](./0116-security-events-go-to-a-wardeon-hub-in-batches-off-the-request-path.md) | Security events go to a Wardeon hub in batches, off the request path | Proposed |
| [0117](./0117-a-wardeon-hub-may-block-addresses-at-the-gateway.md) | A Wardeon hub may block addresses at the gateway, if the gateway asks it | Proposed |
| [0118](./0118-the-rust-gateway-names-gwafs-rules-and-writes-none-of-its-own.md) | The Rust gateway names gwaf's rules and writes none of its own | Accepted |
| [0119](./0119-the-rust-gateway-judges-a-request-once-and-reports-with-the-same-code.md) | The Rust gateway judges a request once, and reports with the same code | Accepted |
| [0120](./0120-the-rust-gateway-is-held-to-what-the-go-one-answers.md) | The Rust gateway is held to what the Go one answers | Accepted |
| [0121](./0121-the-rust-gateway-serves-traffic-from-a-plan-read-once.md) | The Rust gateway serves traffic from a plan that is read once | Accepted |
| [0122](./0122-what-a-route-sets-up-is-a-chain-a-request-goes-through-once.md) | What a route sets up is a chain a request goes through once | Accepted |
| [0123](./0123-a-request-shows-who-it-is-to-one-place-in-the-rust-gateway.md) | A request shows who it is to one place in the Rust gateway | Accepted |
| [0124](./0124-one-record-of-how-a-client-behaved-in-the-rust-gateway.md) | The Rust gateway keeps one record of how a client behaved | Accepted |
| [0125](./0125-what-bodies-hold-is-looked-at-within-one-limit-in-the-rust-gateway.md) | What bodies hold is looked at within one limit in the Rust gateway | Accepted |
| [0126](./0126-the-operators-own-modules-run-in-an-interpreter-in-the-rust-gateway.md) | The operator's own modules run in an interpreter in the Rust gateway | Accepted |
| [0127](./0127-the-firewall-of-the-rust-gateway-reads-answers-whole-and-never-stands-open.md) | The firewall of the Rust gateway is shared, reads answers whole and never stands open | Accepted |
| [0128](./0128-the-rust-gateway-keeps-one-record-for-what-a-client-does-again-and-again.md) | The Rust gateway keeps one record for what a client does again and again | Accepted |
| [0129](./0129-what-the-firewall-of-the-rust-gateway-decided-is-a-line-in-a-file-of-limited-size.md) | What the firewall of the Rust gateway decided is a line in a file of limited size | Accepted |
| [0130](./0130-an-exception-of-the-rust-gateways-firewall-is-one-rule-in-one-field-of-one-path.md) | An exception of the Rust gateway's firewall is one rule in one field of one path | Accepted |
| [0131](./0131-the-rust-gateway-writes-each-websocket-message-anew-after-it-has-read-it.md) | The Rust gateway writes each WebSocket message anew after it has read it | Accepted |
| [0132](./0132-the-rust-gateway-learns-only-from-what-the-backend-itself-took.md) | The Rust gateway learns only from what the backend itself took | Accepted |
| [0133](./0133-the-rust-gateway-shares-an-address-among-its-cores-and-with-nobody-else.md) | The Rust gateway shares an address among its cores and with nobody else | Accepted |
| [0134](./0134-the-rust-gateway-has-certificates-signed-for-hosts-somebody-named.md) | The Rust gateway has certificates signed only for hosts that somebody named, and before anybody visits | Accepted |
| [0135](./0135-the-rust-gateway-keeps-the-backends-it-found-last.md) | The Rust gateway keeps the backends it found last, and lets those of a higher priority stand by | Accepted |
| [0136](./0136-the-rust-gateway-counts-each-request-once.md) | The Rust gateway counts each request once, where it ends | Accepted |
| [0137](./0137-the-rust-gateway-keeps-the-busiest-and-adds-up-the-rest.md) | The Rust gateway keeps the busiest paths, hosts and clients, and adds up the rest | Accepted |
| [0138](./0138-a-rust-backend-has-a-limit-of-requests-and-is-told-who-the-client-is.md) | In Rust, a backend has a limit of requests at once, and may be told who the client is | Accepted |
| [0139](./0139-a-rust-gateway-keeps-the-last-good-copy-of-every-ip-list.md) | In Rust, the gateway keeps the last good copy of every IP list | Accepted |
| [0140](./0140-in-rust-others-are-asked-about-a-client-only-after-it-did-something.md) | In Rust, others are asked about a client only after it did something | Accepted |
| [0141](./0141-rust-nodes-share-a-redis-and-do-without-it-safely.md) | Rust nodes share a Redis, and do without it safely | Accepted |
| [0142](./0142-rust-limits-by-build-and-believes-a-proxys-ja4.md) | The Rust gateway limits by client build, and believes a trusted proxy's JA4 | Accepted |
| [0143](./0143-rust-traces-are-noted-by-the-core-and-kept-by-the-hour.md) | The Rust gateway notes traces on each core, and keeps them in a file for each hour | Accepted |
| [0144](./0144-rust-looks-back-at-what-the-firewall-let-through.md) | The Rust gateway looks back at what the firewall let through | Accepted |
| [0145](./0145-rust-answers-at-a-terminal-and-copies-its-trail.md) | The Rust gateway answers at a terminal, and copies its audit trail to another host | Accepted |
| [0146](./0146-rust-says-which-variables-it-does-not-read.md) | The Rust gateway says which variables it does not read | Accepted |
| [0147](./0147-rust-tells-a-collector-and-the-dashboard-of-incidents.md) | The Rust gateway tells a collector and the dashboard of incidents | Accepted |
| [0148](./0148-rust-asks-each-host-s-clients-for-what-its-route-says.md) | The Rust gateway asks each host's clients for what its route says | Accepted |
| [0149](./0149-the-rust-control-plane-stands-on-beerus-and-decides-before-it-reads.md) | The Rust control plane stands on beerus and decides before it reads | Accepted |
| [0150](./0150-rust-serves-http3-beside-tcp-and-gives-every-request-a-deadline.md) | The Rust gateway serves HTTP/3 beside TCP, and gives every request a deadline | Accepted |
| [0151](./0151-the-rust-gateway-shows-a-host-to-be-ours-in-a-handshake-where-the-settings-say-so.md) | The Rust gateway shows a host to be ours in a handshake, where the settings say so | Accepted |
| [0152](./0152-the-rust-gateway-installs-a-release-only-through-root-and-goes-back-by-itself.md) | The Rust gateway installs a release only through root, and goes back by itself | Accepted |
| [0153](./0153-the-rust-gateway-tells-a-wardeon-hub-and-blocks-for-it-under-its-own-name.md) | The Rust gateway tells a Wardeon hub, and blocks for it under its own name | Accepted |
| [0154](./0154-the-rust-gateway-turns-attackers-away-by-itself-and-archives-what-it-found.md) | The Rust gateway turns attackers away by itself, and archives what it found | Accepted |
| [0155](./0155-every-core-of-the-rust-gateway-keeps-its-listening-sockets-over-a-restart.md) | Every core of the Rust gateway keeps its listening sockets over a restart | Accepted |
| [0156](./0156-the-rust-gateway-does-what-a-kubernetes-object-asks-for-or-says-that-it-does-not.md) | The Rust gateway does what a Kubernetes object asks for, or says that it does not | Accepted |
| [0157](./0157-the-rust-gateway-is-released-as-one-file-that-needs-nothing-of-its-host.md) | The Rust gateway is released as one file that needs nothing of its host | Accepted |
| [0158](./0158-the-filter-in-the-kernel-is-written-in-rust-and-limits-only-what-is-for-the-gateway.md) | The filter in the kernel is written in Rust, and limits only what is for the gateway | Accepted |
| [0159](./0159-a-row-for-a-learned-model-has-every-rule-that-matches.md) | A row for a learned model has every rule that matches | Accepted |
| [0160](./0160-the-rust-gateway-tells-people-and-others-what-it-sees.md) | The Rust gateway tells people and others what it sees | Accepted |
| [0161](./0161-gateways-share-an-address-and-what-they-know-of-clients.md) | Gateways share an address, and what they know of clients | Accepted |
| [0162](./0162-a-setting-that-nothing-reads-is-read-or-gone.md) | A setting that nothing reads is read, or gone | Accepted |

## Conventions

- File name: `NNNN-kebab-case-title.md` (4-digit, zero-padded, monotonically increasing).
- Status values: `Proposed`, `Accepted`, `Accepted (staged)`, `Superseded by NNNN`, `Deprecated`.
- Keep each ADR focused on a single decision. Link related ADRs explicitly.
