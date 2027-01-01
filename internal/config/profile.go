// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"strconv"
	"strings"
	"time"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// Tier is a resource profile preset. It sizes heavy subsystems (correlation
// engine, telemetry sketches, trace store, retention, Pebble, WAF) for the
// deployment's footprint without removing capabilities — every subsystem stays
// configurable; the tier only supplies conservative defaults.
type Tier string

const (
	// TierMinimal is the lowest-footprint profile: correlation and the trace
	// store off, tiny sketches, aggressive retention, request-phase-only WAF.
	TierMinimal Tier = "minimal"
	// TierStandard is the balanced default (~ current behavior).
	TierStandard Tier = "standard"
	// TierEnterprise maximizes detection depth and history at higher resource cost.
	TierEnterprise Tier = "enterprise"
)

// TierDefaults holds the per-subsystem defaults a tier supplies. A subsystem
// reads its own explicit config first and falls back to the matching field here.
type TierDefaults struct {
	Tier Tier

	// Correlation engine (internal/security/correlation).
	CorrelationEnabled      bool
	CorrelationMaxSources   int
	CorrelationMaxPerSource int

	// Database connection pool, per store: the telemetry, auth, audit and WAF
	// stores each open their own.
	DBMaxOpenConns int
	DBMaxIdleConns int
	// SQLiteMaxOpenConns is each store's pool on SQLite instead, where the
	// file admits one writer at a time and reads scale with cores, not with
	// connections. Each connection keeps its own page cache of up to ~8 MiB,
	// so the Postgres sizes -- four stores at 25 connections on standard --
	// could pin 800 MiB of cache on a 2 GB host while queueing on one write
	// lock. GATEON_DB_SQLITE_MAX_OPEN_CONNS overrides it.
	SQLiteMaxOpenConns int

	// Telemetry.
	TelemetryIntervalSeconds int
	// DashboardAggregateInterval is how often, while someone has the
	// dashboard open, the metrics snapshot re-reads the aggregates that span
	// the whole retention window: the threat total, top sources, types and
	// countries, the attack trend and traffic history (ADR 0067). With nobody
	// watching they are not read at all. GATEON_DASHBOARD_AGGREGATE_INTERVAL
	// overrides it.
	DashboardAggregateInterval time.Duration
	FlushIntervalSeconds       int
	TraceStoreEnabled          bool // open the Pebble trace store at all
	// TraceSampleRate is 1 = every request, N = 1-in-N, 0 = none.
	//
	// Minimal is 0 because its trace store is closed: the header maps were being
	// cloned and the record populated per request and then dropped on the floor
	// at recordTraceToStore. That is pure waste and removing it changes nothing
	// anyone can observe.
	//
	// Standard and enterprise are both 1 — every request — which is the
	// behaviour every existing install already has. Turning standard down would
	// cut roughly 7 allocations per request, but it would also mean the trace
	// view stops showing every successful request, and changing a default
	// silently re-prices every deployment that already relies on it. It is left
	// as an operator decision via GATEON_TRACE_SAMPLE_RATE, which is now safe to
	// use because failed requests are recorded regardless of the rate.
	TraceSampleRate uint32
	CMSWidth        int // Count-Min Sketch width
	CMSDepth        int // Count-Min Sketch depth
	EbpfPollSeconds int // eBPF stats poll interval

	// Storage (Pebble + SQL retention).
	RetentionDays       int
	PebbleCacheBytes    int64
	PebbleMemTableBytes int64
	PebbleMaxOpenFiles  int

	// AccessLogMaxPerSecond caps the access-log lines written in one second,
	// across the gateway (ADR 0049). Under journald's default rate limit --
	// 10000 lines in 30 s -- an uncapped per-request log silenced the service's
	// ERRORs and security events above ~333 req/s. The cap leaves that budget
	// to them. GATEON_ACCESS_LOG_MAX_PER_SECOND overrides it; 0 lifts it.
	AccessLogMaxPerSecond int

	// TraceStoreMaxBytes is the most disk the live trace store may use; past
	// it the oldest traces are evicted whatever their age (ADR 0049). Age alone
	// bounded it before, which bounds nothing against traffic: ~1.1 KB a
	// request is ~66 GB a week at 100 req/s. GATEON_TRACE_STORE_MAX_MB
	// overrides it (internal/telemetry/tracebudget).
	TraceStoreMaxBytes int64

	// Trace archive (internal/telemetry/tracearchive): how long archived hours
	// of traces are kept, and the most disk they may take, whichever binds
	// first. The archive itself is off on every tier until it is enabled --
	// turning it on writes to disk every existing install has budgeted for
	// something else -- so these only size it once someone has.
	TraceArchiveRetentionDays int
	TraceArchiveMaxBytes      int64

	// WAFAuditLogMaxBytes bounds each WAF audit log under <data-dir>/audit/waf,
	// together with its one rotated generation (ADR 0112). Nothing bounded it
	// before, and it took a line for every request the WAF saw.
	// GATEON_WAF_AUDIT_LOG_MAX_MB overrides it; 0 lifts it.
	WAFAuditLogMaxBytes int64

	// Security threat archive (internal/telemetry/threatarchive): the most disk
	// archived threats may take; past it the oldest files go first. Off on
	// every tier until log.security_threat_archive_enabled or
	// GATEON_THREAT_ARCHIVE_ENABLED turns it on, for the same reason as the
	// trace archive. GATEON_THREAT_ARCHIVE_MAX_MB overrides it.
	ThreatArchiveMaxBytes int64

	// ArchiveOnRetention is the default for log.archive_on_retention: archive
	// every log retention removes -- traces, security threats and audit
	// entries -- instead of only the ones whose own switch is on. Off on every
	// tier, because turning it on spends disk on three archives that every
	// existing install has budgeted for something else; each archive is still
	// bounded by its own size limit above. GATEON_ARCHIVE_ON_RETENTION
	// overrides it. Resolved by ArchiveOnRetention.
	ArchiveOnRetention bool

	// MitigationCacheEntries is how many enforcement answers -- "this address
	// is shunned until", "this address is not shunned", a fingerprint release
	// -- the telemetry store keeps in front of ip_mitigations. Every request
	// whose address is not in it costs a database read, so a fixed 1,000 meant
	// that any gateway seeing more than a thousand distinct clients in a
	// mitigation epoch read SQL for most of them again and again. An entry,
	// ghost lists included, is about 500 bytes. A flood of new addresses still
	// costs one read per address; the block list (ADR 0058) is what keeps a
	// block enforced through it. GATEON_TELEMETRY_UNMITIGATED_CACHE_SIZE
	// overrides it.
	MitigationCacheEntries int

	// WardeonQueueEvents is how many security events wait for the Wardeon hub
	// (ADR 0116) before new ones are dropped and counted. An event is cut to
	// a 2 KiB message and 1 KiB values before it is queued; the ones the
	// gateway builds are about 1 KiB and at most about 6 KiB, so the queue
	// costs at most ~3 MiB on minimal, ~12 MiB on standard and ~96 MiB on
	// enterprise, and nothing while export is off. GATEON_WARDEON_QUEUE_SIZE
	// overrides it.
	WardeonQueueEvents int

	// PathStatsMaxPathsPerHost and PathStatsMaxRowsPerDay bound the rows
	// path_stats gains in a day (internal/telemetry/pathbudget): past them a
	// host's new paths are counted in one "other" row, and past the day's
	// ceiling every new host and path is. path_stats had a row per distinct
	// path the clients asked for, so a scanner grew it by a row a request.
	// GATEON_PATH_STATS_MAX_PATHS_PER_HOST and
	// GATEON_PATH_STATS_MAX_ROWS_PER_DAY override them.
	PathStatsMaxPathsPerHost int
	PathStatsMaxRowsPerDay   int

	// ThreatFoldWindowSeconds is how long a refusal that repeats an earlier
	// decision or a policy -- a shunned address, a blocked fingerprint, a rate
	// limit, a geofence -- folds its repeats into the row of its first
	// occurrence (internal/telemetry/threatfold, ADR 0114). Each repeat was a
	// security_threats row and an audit row of its own, so a flood from one
	// shunned address grew both at the rate of the flood. ThreatFoldMaxOpen
	// bounds the rows open at once. GATEON_THREAT_FOLD_WINDOW_SECONDS (0 turns
	// folding off) and GATEON_THREAT_FOLD_MAX_OPEN override them.
	ThreatFoldWindowSeconds int
	ThreatFoldMaxOpen       int

	// WAF default tier when WafConfig.Tier is empty.
	WAFTier Tier

	// RLLimiterStates caps how many per-IP reinforcement-learning states the
	// adaptive rate limiter keeps (internal/ai). The keys are remote addresses
	// chosen by whoever is sending traffic, so this is an adversary-controlled
	// structure and needs an explicit ceiling, not a natural one. Each entry is
	// a few dozen bytes; the ceiling is about bounding worst-case growth, not
	// steady-state cost.
	RLLimiterStates int

	// AuthAttemptsPerMinute is how many requests one client -- an IPv4
	// address, an IPv6 /64 -- may make a minute, and at once, to the public
	// endpoints that can reach a password check: sign-in, the 2FA steps and
	// setup, over REST, Connect and gRPC alike (ADR 0053). Ten covers a
	// sign-in, its second step and a few typos; the old limit was five a minute
	// on /v1/login alone. GATEON_AUTH_ATTEMPTS_PER_MINUTE overrides it.
	AuthAttemptsPerMinute int

	// AuthHashConcurrency is how many password hashes run at once in the whole
	// process, besides one reserved for an account's known source; never more
	// than half of GOMAXPROCS. A hash is a core for tens of milliseconds, and an
	// unknown username costs one too, so without a bound a flood of sign-ins
	// took every core from the data plane. GATEON_AUTH_HASH_CONCURRENCY
	// overrides it.
	AuthHashConcurrency int

	// EntryPointMaxConnections is how many connections an entrypoint holds
	// open at once when its own max_connections is 0: on a TCP entrypoint L4
	// sessions and connections still being inspected, on an HTTP one its
	// HTTP/1 and HTTP/2 connections, idle keep-alive ones included, and the
	// QUIC connections of HTTP/3 (ADR 0032). A connection costs a client one
	// SYN and the gateway a goroutine or two, buffers and descriptors -- six
	// for a spliced L4 session -- so without a ceiling a flood of them is paid
	// for by the gateway alone.
	EntryPointMaxConnections int

	// EntryPointMaxConnPerAddr is how many concurrent connections one source
	// address may hold on a single entrypoint (ADR 0036). EntryPointMaxConnections
	// bounds what a flood costs the gateway; it does not bound who pays, so one
	// client could fill an entrypoint by itself. This is the tighter, per-client
	// bound: a connection past it is refused at accept. Loopback and
	// GATEON_MITIGATION_ALLOWLIST are exempt, so a local proxy -- behind which
	// every client is loopback -- is never capped by the address it shares.
	// The map that counts holds an entry only while an address has a connection
	// open, so it is bounded by EntryPointMaxConnections, not by the address
	// space. GATEON_ENTRYPOINT_MAX_CONN_PER_ADDR overrides it; 0 disables it.
	EntryPointMaxConnPerAddr int

	// EntryPointHandshakeTimeout is how long an HTTP entrypoint lets a
	// connection go without delivering a complete request -- the TLS handshake
	// and the request's headers -- before it is closed. Under pressure, when
	// three quarters of the entrypoint's connections are held, a new
	// connection gets EntryPointHandshakeTimeoutUnderPressure instead. A
	// connection that has proved nothing held a slot for the full ten-second
	// header timeout, so sixty addresses reconnecting bare TCP connections
	// kept every slot full and refused everyone else (review D1).
	// GATEON_ENTRYPOINT_HANDSHAKE_TIMEOUT and
	// GATEON_ENTRYPOINT_HANDSHAKE_TIMEOUT_UNDER_PRESSURE override them.
	EntryPointHandshakeTimeout              time.Duration
	EntryPointHandshakeTimeoutUnderPressure time.Duration

	// EntryPointMaxUnprovenPerAddr is how many connections one source address
	// may hold on an HTTP entrypoint before any of them has delivered a
	// complete request: far fewer than EntryPointMaxConnPerAddr, which bounds
	// connections that are serving requests. When the entrypoint is full, the
	// oldest such connection is closed to admit a new one instead of the new
	// one being refused (review D1). Loopback and GATEON_MITIGATION_ALLOWLIST
	// are exempt. GATEON_ENTRYPOINT_MAX_UNPROVEN_PER_ADDR overrides it; 0
	// disables the cap and the eviction.
	EntryPointMaxUnprovenPerAddr int

	// H2MaxConcurrentStreams is SETTINGS_MAX_CONCURRENT_STREAMS on every HTTP
	// entrypoint's HTTP/2 connections. GATEON_H2_MAX_CONCURRENT_STREAMS
	// overrides it.
	H2MaxConcurrentStreams uint32

	// H3MaxConcurrentStreams is how many request streams one HTTP/3 (QUIC)
	// connection may have open at once -- quic-go's MaxIncomingStreams. It was
	// a fixed 1000 on every profile, so with 256 QUIC connections an address
	// could hold 256,000 streams: the HTTP/2 stream flood, over UDP (audit
	// 2026-11-20 A2). Sized as H2MaxConcurrentStreams is.
	// GATEON_H3_MAX_CONCURRENT_STREAMS overrides it.
	H3MaxConcurrentStreams int64

	// H2MaxResetsPerSecond is how many streams one HTTP/2 connection may have
	// cancelled by its client in a second before the connection is closed.
	// net/http bounds how many handlers a connection runs at once, not how
	// fast its client opens and resets streams, so 128 connections doing it
	// took the 2 GB host to its memory limit (review D2, CVE-2023-44487).
	// GATEON_H2_MAX_RESETS_PER_SECOND overrides it; 0 disables the guard.
	H2MaxResetsPerSecond int
	// H2ResetCoolOff is how long new connections from an address are refused
	// after one of its HTTP/2 connections was closed for rapid reset: closed
	// connections reconnected at once, and parsing their frames kept the
	// CPU saturated. GATEON_H2_RESET_COOLOFF overrides it; 0 disables it.
	H2ResetCoolOff time.Duration

	// BackendMaxInflight is how many requests the gateway has in flight to one
	// backend target at once; BackendQueueTimeout is how long a request past
	// it waits for one to finish before it is answered 503 with Retry-After.
	// Nothing bounded it, so connections to a backend numbered whatever
	// concurrency an attacker could create -- 18,822 descriptors in the
	// rapid-reset experiment -- and the flood was handed on (review D3).
	// GATEON_BACKEND_MAX_INFLIGHT (0 disables) and GATEON_BACKEND_QUEUE_TIMEOUT
	// override them.
	BackendMaxInflight  int
	BackendQueueTimeout time.Duration

	// WAFMaxLargeBodyInspections is how many request bodies over 64 KiB the
	// WAF inspects at once in the whole process. Inspection holds several
	// times a body's length until the request has been proxied -- about 7.75
	// MiB for a 1 MiB form -- so concurrency, not any one body, is what
	// exhausts memory, and no per-address cap bounds it. A body that finds
	// every slot taken for two seconds is refused with 503 and Retry-After,
	// never forwarded uninspected. GATEON_WAF_MAX_LARGE_BODY_INSPECTIONS
	// overrides it; it cannot be switched off.
	WAFMaxLargeBodyInspections int

	// WAFWebSocketMessageLimit is the largest WebSocket message, in bytes, a
	// route with WebSocket inspection holds to judge it, when the route sets
	// no limit of its own. A connection holds at most 2.25 times this while a
	// message is arriving and nothing between messages, so the worst case is
	// this times the connections a client can keep mid-message, which the
	// entrypoint's connection caps bound. A larger message closes the
	// connection (1009). GATEON_WAF_WEBSOCKET_MESSAGE_LIMIT overrides it.
	WAFWebSocketMessageLimit int

	// WAFCorpusEntries is how many sampled requests the gateway keeps for
	// tuning the WAF (ADR 0097), across every route that samples. One entry
	// holds at most 4 KiB, so this times 4 KiB is the sample's whole memory
	// bound; nothing is held when no route samples. A new entry displaces the
	// oldest. GATEON_WAF_CORPUS_ENTRIES overrides it.
	WAFCorpusEntries int

	// WAFAdvisoryQueue is how many sampled requests may wait to be sent to
	// the advisory worker (ADR 0104), across every route that asks it. One
	// sample holds at most about 6 KiB, so this times 6 KiB is the queue's
	// whole memory bound; nothing is held when no worker is configured. A
	// full queue drops the sample. GATEON_WAF_ADVISORY_QUEUE overrides it.
	WAFAdvisoryQueue int

	// WAFBypassWatchSources is how many client addresses the bypass watch
	// follows at once (ADR 0107): clients the WAF refused, whose next
	// forwarded request on the same endpoint may be the payload that got
	// through. One holds at most eight endpoints of about 600 bytes, so this
	// times about 5 KiB is the watch's whole memory bound. The client refused
	// longest ago makes room. GATEON_WAF_BYPASS_SOURCES overrides it; 0 turns
	// the watch off.
	WAFBypassWatchSources int

	// AIAgentMaxPrefixes is how many address prefixes the AI agent range
	// lists may hold in force across every list (ADR 0108). A netip.Prefix
	// is 32 bytes, so it is also the lists' memory bound. A list that would
	// take the total past it is refused whole and its last good copy kept.
	// GATEON_AI_AGENT_MAX_PREFIXES overrides it.
	AIAgentMaxPrefixes int

	// CompressMaxBrotliEncoders is how many responses the compress middleware
	// brotli-encodes at once in the whole process (ADR 0073). One encoder holds
	// about 2.6 MiB once it has seen more than its 256 KiB window -- gzip about
	// 1 MiB -- and every client that offers br asks for one, so it is the
	// count, not any one response, that runs out of memory. A response that
	// finds every encoder in use is sent gzip, or unencoded to a client that
	// takes only br; it never waits. GATEON_COMPRESS_MAX_BROTLI_ENCODERS
	// overrides it; it cannot be switched off.
	CompressMaxBrotliEncoders int

	// SchemaMaxBodyBytes is the longest request body the schema_validation
	// middleware decodes (ADR 0074); a longer one is refused with 413 before
	// any of it is decoded. Decoding JSON into a generic value holds up to
	// about 45 times the body's length, so the gateway's 10 MiB request limit
	// is far too loose a bound for it. A route's max_body_bytes overrides it
	// for that route, and GATEON_SCHEMA_VALIDATION_MAX_BODY_BYTES for every
	// route that sets none.
	SchemaMaxBodyBytes int64

	// SchemaMaxLargeBodies is how many bodies over 64 KiB the
	// schema_validation middleware decodes at once in the whole process
	// (ADR 0074). A body that finds every slot taken for two seconds is
	// refused with 503 and Retry-After, never forwarded unvalidated.
	// GATEON_SCHEMA_VALIDATION_MAX_LARGE_BODIES overrides it; it cannot be
	// switched off.
	SchemaMaxLargeBodies int

	// FileScanMaxConcurrent and FileScanMaxBytes size the upload scanner
	// (file_security) on a route that sets neither max_concurrent_scans nor
	// max_scan_bytes: how many uploads it buffers and scans at once, and the
	// largest body it accepts (a larger one is refused with 413). A scan holds
	// the whole body and then the part it is inspecting, so the worst case is
	// about 2 x concurrent x bytes resident. These were fixed at 4 x 64 MiB on
	// every tier -- ~512 MiB, a quarter of the minimal target's 2 GB, for one
	// middleware -- so minimal is sized down; standard keeps exactly what every
	// existing install already has. GATEON_FILE_SCAN_MAX_CONCURRENT and
	// GATEON_FILE_SCAN_MAX_MB override; neither can be switched off.
	FileScanMaxConcurrent int
	FileScanMaxBytes      int64

	// MaxHeaderBytes is the most request-header bytes an HTTP listener --
	// every entrypoint and the management listener, over HTTP/1, HTTP/2 and
	// HTTP/3 -- buffers for one request; a request past it is refused with 431
	// (ADR 0042). A connection still sending its header holds up to this much,
	// and EntryPointMaxConnections such connections are what one tier must
	// survive, so the product of the two is sized against the tier's memory --
	// the arithmetic is in the ADR. It used to be 1 MiB everywhere, which at
	// the minimal tier's 1000 connections is more than the 2 GB host has.
	// GATEON_MAX_HEADER_BYTES overrides it.
	MaxHeaderBytes int

	// StreamIdleTimeout and StreamMaxLifetime bound a response that is allowed
	// to outlive its entrypoint's per-request deadlines: a WebSocket tunnel
	// once the backend has answered 101, and a response the server answered
	// as text/event-stream (ADR 0042). Idle ends it when no byte has moved in
	// either direction for that long; MaxLifetime ends it that long after it
	// began, however busy. GATEON_STREAM_IDLE_TIMEOUT and
	// GATEON_STREAM_MAX_LIFETIME override them; 0 disables either.
	StreamIdleTimeout time.Duration
	StreamMaxLifetime time.Duration

	// BlockLookupTimeout is the longest a request, or a connection being
	// accepted, waits for the database to say whether its address or
	// fingerprint is blocked (ADR 0054). Past it the lookup is answered as a
	// failed one is (ADR 0043): served, unless this node's cache already holds
	// a block. With no deadline a Postgres that stopped answering held every
	// new client for as long as it stayed stopped. A healthy point read takes
	// a millisecond or two; the minimal tier's small hosts get more headroom
	// for scheduling, the enterprise tier's request rates less.
	// GATEON_BLOCK_LOOKUP_TIMEOUT overrides it.
	BlockLookupTimeout time.Duration

	// IPFeedMaxEntries and IPFeedMaxBytes bound the IP reputation feeds in
	// force, across every feed: how many entries (an address or a prefix,
	// one per line) and how many bytes of index they may hold (ADR 0061).
	// An entry past either bound is refused, counted and logged. Nothing
	// bounded the index before: a million IPv4 addresses held ~500 MiB and
	// took ~1 GiB per refresh, and a million IPv6 ones ran the 2 GB host out
	// of memory. The index is now compact -- 8 bytes an IPv4 entry, 32 an IPv6
	// one -- so the byte bound is what decides for an IPv6 feed.
	// GATEON_IP_FEED_MAX_ENTRIES and GATEON_IP_FEED_MAX_MB override them.
	IPFeedMaxEntries int
	IPFeedMaxBytes   int64

	// IPFeedCoverageV4Prefix and IPFeedCoverageV6Prefix bound the address
	// space every feed may cover together, as a prefix length: at most one
	// /N's worth of each family (ADR 0061). Each entry is already bounded to a
	// /8 or a /32, but 256 lines "N.0.0.0/8" refused every IPv4 client. The
	// same in every tier: it is a bound on what a feed may refuse, not on what
	// it costs. IPv4 is a /4 (one sixteenth of the space), not a /8: FireHOL
	// level 1, the feed most installs start with, lists bogon and private ranges
	// (0/8, 10/8, 127/8, 100.64/10, ...) worth four to five /8s, and a /8 budget
	// took entries of it out of force on upgrade. GATEON_IP_FEED_COVERAGE_V4
	// (1-32) and GATEON_IP_FEED_COVERAGE_V6 (1-64) override them.
	IPFeedCoverageV4Prefix int
	IPFeedCoverageV6Prefix int

	// UpdateCheckInterval is how often the gateway asks its release source
	// whether a newer version exists (ADR 0085): two small files over HTTPS,
	// so the same on every tier. GATEON_UPDATE_CHECK_INTERVAL overrides it,
	// between an hour and thirty days; GATEON_UPDATE_CHECK=0 turns the check
	// off.
	UpdateCheckInterval time.Duration

	// UpdateAutoInstall is whether a release is installed without anyone
	// asking (ADR 0087). Off on every tier: an upgrade restarts the gateway,
	// and a gateway that restarts itself on a schedule nobody chose is a
	// surprise, whatever the size of the host. The setting turns it on;
	// GATEON_UPDATE_AUTO_INSTALL overrides the setting either way.
	UpdateAutoInstall bool
	// UpdateWindow is the local time of day, "HH:MM-HH:MM", in which an
	// automatic install may start when the setting names none.
	// GATEON_UPDATE_WINDOW overrides it.
	UpdateWindow string
	// UpgradeReadyTimeout is how long a newly installed binary has to report
	// ready before the previous one is put back. The same on every tier: it
	// bounds an outage, and start-up time does not follow the tier.
	// GATEON_UPGRADE_READY_TIMEOUT overrides it, between 15 s and 15 min.
	UpgradeReadyTimeout time.Duration
	// MigrationBackup is whether a database is copied before a newer gateway
	// migrates it: a SQLite file copied aside, which is what lets a failed
	// upgrade be undone, and a PostgreSQL database dumped with pg_dump (ADR
	// 0105). On everywhere; it costs free disk about equal to the database.
	// GATEON_MIGRATION_BACKUP=0 turns it off.
	MigrationBackup bool
	// SocketHandoff is whether the gateway hands its listening sockets to
	// the service manager so that they stay open across a restart (ADR
	// 0092). On for every tier: it costs one descriptor per listener in the
	// manager and nothing on the request path. GATEON_SOCKET_HANDOFF=false
	// turns it off.
	SocketHandoff bool
}

// NormalizeTier coerces an arbitrary string to a known tier, defaulting to
// TierStandard for empty/unknown values.
func NormalizeTier(s string) Tier {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(TierMinimal):
		return TierMinimal
	case string(TierEnterprise):
		return TierEnterprise
	case string(TierStandard):
		return TierStandard
	default:
		return TierStandard
	}
}

// ResolveProfile determines the active tier. The GATEON_PROFILE environment
// variable wins (so a container can pin its footprint regardless of stored
// config); otherwise GlobalConfig.profile is used; otherwise TierStandard.
func ResolveProfile() Tier {
	if env := strings.TrimSpace(os.Getenv("GATEON_PROFILE")); env != "" {
		return NormalizeTier(env)
	}
	if gc := GetGlobalConfig(); gc != nil && gc.Profile != "" {
		return NormalizeTier(gc.Profile)
	}
	return TierStandard
}

// DefaultsFor returns the conservative defaults for a tier.
func DefaultsFor(tier Tier) TierDefaults {
	switch tier {
	case TierMinimal:
		return TierDefaults{
			Tier:                                    TierMinimal,
			CorrelationEnabled:                      false,
			CorrelationMaxSources:                   500,
			CorrelationMaxPerSource:                 32,
			TraceStoreEnabled:                       false,
			TraceSampleRate:                         0,
			CMSWidth:                                512,
			CMSDepth:                                3,
			EbpfPollSeconds:                         10,
			RetentionDays:                           1,
			PebbleCacheBytes:                        4 << 20, // 4 MiB
			PebbleMemTableBytes:                     1 << 20, // 1 MiB
			PebbleMaxOpenFiles:                      50,
			TraceStoreMaxBytes:                      256 << 20, // 256 MiB
			AccessLogMaxPerSecond:                   50,
			TraceArchiveRetentionDays:               7,
			TraceArchiveMaxBytes:                    256 << 20, // 256 MiB
			WAFAuditLogMaxBytes:                     32 << 20,  // 32 MiB a log, rotated generation included
			ThreatArchiveMaxBytes:                   256 << 20, // 256 MiB
			ArchiveOnRetention:                      false,     // off on every tier
			MitigationCacheEntries:                  4_000,     // ~2 MiB
			WardeonQueueEvents:                      512,
			PathStatsMaxPathsPerHost:                500,
			PathStatsMaxRowsPerDay:                  5_000,
			ThreatFoldWindowSeconds:                 300,
			ThreatFoldMaxOpen:                       1024,
			DBMaxOpenConns:                          5,
			DBMaxIdleConns:                          5,
			SQLiteMaxOpenConns:                      2,
			TelemetryIntervalSeconds:                30,
			DashboardAggregateInterval:              2 * time.Minute,
			FlushIntervalSeconds:                    10,
			WAFTier:                                 TierMinimal,
			RLLimiterStates:                         2000,
			AuthAttemptsPerMinute:                   10,
			AuthHashConcurrency:                     1,
			EntryPointMaxConnections:                1000,
			EntryPointMaxConnPerAddr:                128,
			EntryPointHandshakeTimeout:              5 * time.Second,
			EntryPointHandshakeTimeoutUnderPressure: time.Second,
			EntryPointMaxUnprovenPerAddr:            16,
			H2MaxConcurrentStreams:                  100,
			H3MaxConcurrentStreams:                  100,
			H2MaxResetsPerSecond:                    100,
			H2ResetCoolOff:                          10 * time.Second,
			BackendMaxInflight:                      256,
			BackendQueueTimeout:                     2 * time.Second,
			WAFMaxLargeBodyInspections:              4,
			WAFWebSocketMessageLimit:                16 << 10, // 16 KiB
			WAFCorpusEntries:                        512,      // at most 2 MiB
			WAFAdvisoryQueue:                        64,       // at most 384 KiB
			WAFBypassWatchSources:                   256,      // at most 1.25 MiB
			AIAgentMaxPrefixes:                      4096,     // at most 128 KiB
			CompressMaxBrotliEncoders:               8,
			SchemaMaxBodyBytes:                      1 << 20, // 1 MiB
			SchemaMaxLargeBodies:                    2,
			FileScanMaxConcurrent:                   2,
			FileScanMaxBytes:                        16 << 20, // 16 MiB; ~64 MiB resident at worst
			MaxHeaderBytes:                          32 << 10, // 32 KiB
			StreamIdleTimeout:                       2 * time.Minute,
			StreamMaxLifetime:                       time.Hour,
			BlockLookupTimeout:                      200 * time.Millisecond,
			IPFeedMaxEntries:                        250_000,
			IPFeedMaxBytes:                          8 << 20, // 8 MiB
			IPFeedCoverageV4Prefix:                  4,
			IPFeedCoverageV6Prefix:                  32,
			UpdateCheckInterval:                     24 * time.Hour,
			UpdateAutoInstall:                       false,
			UpdateWindow:                            defaultUpdateWindow,
			UpgradeReadyTimeout:                     90 * time.Second,
			MigrationBackup:                         true,
			SocketHandoff:                           true,
		}
	case TierEnterprise:
		return TierDefaults{
			Tier:                                    TierEnterprise,
			CorrelationEnabled:                      true,
			CorrelationMaxSources:                   10000,
			CorrelationMaxPerSource:                 256,
			TraceStoreEnabled:                       true,
			TraceSampleRate:                         1,
			CMSWidth:                                4096,
			CMSDepth:                                4,
			EbpfPollSeconds:                         2,
			RetentionDays:                           30,
			PebbleCacheBytes:                        32 << 20, // 32 MiB
			PebbleMemTableBytes:                     8 << 20,  // 8 MiB
			PebbleMaxOpenFiles:                      500,
			TraceStoreMaxBytes:                      20 << 30, // 20 GiB
			AccessLogMaxPerSecond:                   200,
			TraceArchiveRetentionDays:               365,
			TraceArchiveMaxBytes:                    20 << 30,  // 20 GiB
			WAFAuditLogMaxBytes:                     512 << 20, // 512 MiB a log, rotated generation included
			ThreatArchiveMaxBytes:                   10 << 30,  // 10 GiB
			ArchiveOnRetention:                      false,     // off on every tier
			MitigationCacheEntries:                  100_000,   // ~50 MiB
			WardeonQueueEvents:                      16_384,
			PathStatsMaxPathsPerHost:                10_000,
			PathStatsMaxRowsPerDay:                  200_000,
			ThreatFoldWindowSeconds:                 60,
			ThreatFoldMaxOpen:                       16384,
			DBMaxOpenConns:                          100,
			DBMaxIdleConns:                          50,
			SQLiteMaxOpenConns:                      8,
			TelemetryIntervalSeconds:                2,
			DashboardAggregateInterval:              30 * time.Second,
			FlushIntervalSeconds:                    1,
			WAFTier:                                 TierEnterprise,
			RLLimiterStates:                         100000,
			AuthAttemptsPerMinute:                   10,
			AuthHashConcurrency:                     4,
			EntryPointMaxConnections:                50000,
			EntryPointMaxConnPerAddr:                1024,
			EntryPointHandshakeTimeout:              5 * time.Second,
			EntryPointHandshakeTimeoutUnderPressure: time.Second,
			EntryPointMaxUnprovenPerAddr:            64,
			H2MaxConcurrentStreams:                  250,
			H3MaxConcurrentStreams:                  250,
			H2MaxResetsPerSecond:                    200,
			H2ResetCoolOff:                          10 * time.Second,
			BackendMaxInflight:                      8192,
			BackendQueueTimeout:                     2 * time.Second,
			WAFMaxLargeBodyInspections:              64,
			WAFWebSocketMessageLimit:                256 << 10, // 256 KiB
			WAFCorpusEntries:                        8192,      // at most 32 MiB
			WAFAdvisoryQueue:                        1024,      // at most 6 MiB
			WAFBypassWatchSources:                   4096,      // at most 20 MiB
			AIAgentMaxPrefixes:                      65536,     // at most 2 MiB
			CompressMaxBrotliEncoders:               128,
			SchemaMaxBodyBytes:                      4 << 20, // 4 MiB
			SchemaMaxLargeBodies:                    16,
			FileScanMaxConcurrent:                   8,
			FileScanMaxBytes:                        64 << 20, // 64 MiB; ~1 GiB resident at worst
			MaxHeaderBytes:                          64 << 10, // 64 KiB
			StreamIdleTimeout:                       10 * time.Minute,
			StreamMaxLifetime:                       12 * time.Hour,
			BlockLookupTimeout:                      50 * time.Millisecond,
			IPFeedMaxEntries:                        4_000_000,
			IPFeedMaxBytes:                          128 << 20, // 128 MiB
			IPFeedCoverageV4Prefix:                  4,
			IPFeedCoverageV6Prefix:                  32,
			UpdateCheckInterval:                     24 * time.Hour,
			UpdateAutoInstall:                       false,
			UpdateWindow:                            defaultUpdateWindow,
			UpgradeReadyTimeout:                     90 * time.Second,
			MigrationBackup:                         true,
			SocketHandoff:                           true,
		}
	default: // TierStandard
		return TierDefaults{
			Tier:                                    TierStandard,
			CorrelationEnabled:                      true,
			CorrelationMaxSources:                   2000,
			CorrelationMaxPerSource:                 64,
			TraceStoreEnabled:                       true,
			TraceSampleRate:                         1,
			CMSWidth:                                2048,
			CMSDepth:                                4,
			EbpfPollSeconds:                         2,
			RetentionDays:                           7,
			PebbleCacheBytes:                        8 << 20, // 8 MiB
			PebbleMemTableBytes:                     4 << 20, // 4 MiB
			PebbleMaxOpenFiles:                      200,
			TraceStoreMaxBytes:                      2 << 30, // 2 GiB
			AccessLogMaxPerSecond:                   100,
			TraceArchiveRetentionDays:               90,
			TraceArchiveMaxBytes:                    2 << 30,   // 2 GiB
			WAFAuditLogMaxBytes:                     128 << 20, // 128 MiB a log, rotated generation included
			ThreatArchiveMaxBytes:                   1 << 30,   // 1 GiB
			ArchiveOnRetention:                      false,     // off on every tier
			MitigationCacheEntries:                  20_000,    // ~10 MiB
			WardeonQueueEvents:                      2_048,
			PathStatsMaxPathsPerHost:                2_000,
			PathStatsMaxRowsPerDay:                  20_000,
			ThreatFoldWindowSeconds:                 60,
			ThreatFoldMaxOpen:                       4096,
			DBMaxOpenConns:                          25,
			DBMaxIdleConns:                          25,
			SQLiteMaxOpenConns:                      4,
			TelemetryIntervalSeconds:                5,
			DashboardAggregateInterval:              time.Minute,
			FlushIntervalSeconds:                    2,
			WAFTier:                                 TierStandard,
			RLLimiterStates:                         20000,
			AuthAttemptsPerMinute:                   10,
			AuthHashConcurrency:                     2,
			EntryPointMaxConnections:                10000,
			EntryPointMaxConnPerAddr:                256,
			EntryPointHandshakeTimeout:              5 * time.Second,
			EntryPointHandshakeTimeoutUnderPressure: time.Second,
			EntryPointMaxUnprovenPerAddr:            16,
			H2MaxConcurrentStreams:                  100,
			H3MaxConcurrentStreams:                  100,
			H2MaxResetsPerSecond:                    100,
			H2ResetCoolOff:                          10 * time.Second,
			BackendMaxInflight:                      1024,
			BackendQueueTimeout:                     2 * time.Second,
			WAFMaxLargeBodyInspections:              16,
			WAFWebSocketMessageLimit:                64 << 10, // 64 KiB
			WAFCorpusEntries:                        2048,     // at most 8 MiB
			WAFAdvisoryQueue:                        256,      // at most 1.5 MiB
			WAFBypassWatchSources:                   1024,     // at most 5 MiB
			AIAgentMaxPrefixes:                      16384,    // at most 512 KiB
			CompressMaxBrotliEncoders:               32,
			SchemaMaxBodyBytes:                      1 << 20, // 1 MiB
			SchemaMaxLargeBodies:                    8,
			FileScanMaxConcurrent:                   4,
			FileScanMaxBytes:                        64 << 20, // 64 MiB; unchanged from the old fixed default
			MaxHeaderBytes:                          32 << 10, // 32 KiB
			StreamIdleTimeout:                       5 * time.Minute,
			StreamMaxLifetime:                       4 * time.Hour,
			BlockLookupTimeout:                      100 * time.Millisecond,
			IPFeedMaxEntries:                        1_000_000,
			IPFeedMaxBytes:                          32 << 20, // 32 MiB
			IPFeedCoverageV4Prefix:                  4,
			IPFeedCoverageV6Prefix:                  32,
			UpdateCheckInterval:                     24 * time.Hour,
			UpdateAutoInstall:                       false,
			UpdateWindow:                            defaultUpdateWindow,
			UpgradeReadyTimeout:                     90 * time.Second,
			MigrationBackup:                         true,
			SocketHandoff:                           true,
		}
	}
}

// CurrentTierDefaults resolves the active profile and returns its defaults.
func CurrentTierDefaults() TierDefaults {
	return DefaultsFor(ResolveProfile())
}

// EnvArchiveOnRetention overrides log.archive_on_retention and the tier's
// default. A value strconv.ParseBool does not accept is ignored rather than
// guessed at, as every other archive variable is.
// defaultUpdateWindow is when an automatic install may start on every tier:
// the small hours of the host's own clock, where a restart is least noticed.
const defaultUpdateWindow = "02:00-04:00"

const EnvArchiveOnRetention = "GATEON_ARCHIVE_ON_RETENTION"

// ArchiveOnRetention reports whether every log is to be archived on
// retention, as the global configuration stands now. It is cheap enough to
// call on every retention pass, so a saved change takes effect without a
// restart.
func ArchiveOnRetention() bool {
	return ArchiveOnRetentionFor(GetGlobalConfig().GetLog())
}

// ArchiveOnRetentionFor resolves the switch for l: the environment variable
// when it is set and valid, otherwise l's setting, otherwise the tier's
// default. A false setting cannot be told from an unset one, so it falls
// through to the tier, which is off everywhere today.
//
// The switch only ever adds an archive. A per-log switch that is on stays on
// whatever this says, and each per-log GATEON_*_ARCHIVE_ENABLED variable,
// applied after it, still has the last word for its own log.
func ArchiveOnRetentionFor(l *gateonv1.LogConfig) bool {
	if b, err := strconv.ParseBool(strings.TrimSpace(os.Getenv(EnvArchiveOnRetention))); err == nil {
		return b
	}
	return l.GetArchiveOnRetention() || CurrentTierDefaults().ArchiveOnRetention
}
