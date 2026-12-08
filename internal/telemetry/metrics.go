// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package telemetry

import (
	"context"
	"net/http"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/ebpf"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/process"
)

var (
	GlobalCMS = NewCMSketch(2048, 4)
	GlobalHHH = NewHHHCounter()
)

// StartEBpFPollLoop starts a background worker to poll eBPF stats and update Prometheus metrics.
func StartEBpFPollLoop(ctx context.Context, manager ebpf.Manager) {
	if manager == nil {
		return
	}

	// Poll cadence follows the resource profile: the minimal tier polls less
	// often to cut idle CPU wakeups, enterprise keeps the tight 2s cadence.
	interval := time.Duration(config.CurrentTierDefaults().EbpfPollSeconds) * time.Second
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	logger.L.LogInfo("eBPF metrics polling loop started", "interval", interval)

	lastDropped := make(map[string]uint64)
	// Track attachment so we log the transition once (not every tick). attached
	// starts unset so the first observation is always logged — this is the
	// operator's answer to "why are the eBPF metrics zero?".
	var lastAttached *bool

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			stats, err := manager.GetMapStats()
			if err != nil {
				logger.L.LogError("failed to get eBPF map stats", "error", err)
				continue
			}

			if lastAttached == nil || *lastAttached != stats.Attached {
				if stats.Attached {
					logger.L.LogInfo("eBPF program attached; metrics now live", "interface", stats.Interface, "mode", stats.AttachMode)
				} else {
					logger.L.LogError("eBPF enabled but XDP program is NOT attached; metrics will stay zero",
						"interface", stats.Interface, "load_error", stats.LoadError)
				}
				a := stats.Attached
				lastAttached = &a
			}

			ActiveShunnedEntitiesTotal.WithLabelValues("ip").Set(float64(stats.ShunnedIPsCount))

			for reason, count := range stats.DroppedPackets {
				if last, ok := lastDropped[reason]; ok {
					if count > last {
						EbpfDroppedPacketsTotal.WithLabelValues(reason).Add(float64(count - last))
					}
				} else if count > 0 {
					EbpfDroppedPacketsTotal.WithLabelValues(reason).Add(float64(count))
				}
				lastDropped[reason] = count
			}
		}
	}
}

// --- Counters ---

// RequestsTotal counts HTTP requests broken down by route, service, method, and status code.
var RequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_requests_total",
	Help: "Total number of HTTP requests by route, service, method, and status code.",
}, []string{"route", "service", "method", "status_code"})

// RequestBytesTotal counts request/response bytes by route and direction.
var RequestBytesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_request_bytes_total",
	Help: "Total bytes transferred by route and direction (in/out).",
}, []string{"route", "direction"})

// RequestFailuresTotal counts failed requests broken down by route and reason.
var RequestFailuresTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_request_failures_total",
	Help: "Total number of failed requests by route and reason.",
}, []string{"route", "reason"})

// RequestOutcomesTotal counts every HTTP request exactly once, by what
// became of it: "forwarded" (every middleware on its route passed it to the
// backend), "refused" (the gateway answered it with an error before any
// backend saw it: a WAF or IP-filter deny, a rate limit, a mitigation, no
// route) or "answered" (the gateway answered it itself without an error: a
// redirect, a challenge page, a cached response).
//
// It is the mitigation funnel's baseline (ADR 0048). gateon_requests_total
// cannot be: a proxied request is recorded under its entrypoint's label and
// its route's, so summing it counted every request twice, and nothing in it
// says whether the backend was reached. One fixed label, three values.
var RequestOutcomesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_request_outcomes_total",
	Help: "HTTP requests by outcome (forwarded, refused, answered), each counted once.",
}, []string{labelOutcome})

// labelOutcome names the outcome label.
const labelOutcome = "outcome"

// Request outcome labels and their pre-resolved series, so recording one is a
// single atomic add on the request path.
const (
	OutcomeForwarded = "forwarded"
	OutcomeRefused   = "refused"
	OutcomeAnswered  = "answered"
)

var (
	requestsForwarded = RequestOutcomesTotal.WithLabelValues(OutcomeForwarded)
	requestsRefused   = RequestOutcomesTotal.WithLabelValues(OutcomeRefused)
	requestsAnswered  = RequestOutcomesTotal.WithLabelValues(OutcomeAnswered)
)

// RecordRequestOutcome counts one finished request: forwarded when its route
// handed it to the backend, otherwise refused for an error status and
// answered for any other.
func RecordRequestOutcome(forwarded bool, status int) {
	switch {
	case forwarded:
		requestsForwarded.Inc()
	case status >= 400:
		requestsRefused.Inc()
	default:
		requestsAnswered.Inc()
	}
}

// ClientInternalHeadersStrippedTotal counts framework-internal headers a client
// sent and the entrypoint removed (request.InternalHeaders), by the header's
// canonical name. The label is bounded by that list, never by what a client
// typed: an alias spelling is counted under the name it folds to.
var ClientInternalHeadersStrippedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_client_internal_headers_stripped_total",
	Help: "Framework-internal request headers sent by a client and removed at the entrypoint, by header.",
}, []string{"header"})

// MiddlewareWAFSchemaViolationsTotal counts requests that fell outside a
// route's OpenAPI document, by what was wrong and by whether the route records
// or enforces. The violation label is gwaf's fixed vocabulary and the mode has
// two values; neither is anything a client wrote.
var MiddlewareWAFSchemaViolationsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_waf_schema_violations_total",
	Help: "Requests outside a route's OpenAPI document, by violation and mode (record or enforce).",
}, []string{"route", "violation", "mode"})

// MiddlewareWAFWebSocketClosedTotal counts WebSocket connections the WAF
// closed, and oversize messages a recording route forwarded unread, by why:
// refused, oversize or protocol. The reason is this package's vocabulary.
var MiddlewareWAFWebSocketClosedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_waf_websocket_closed_total",
	Help: "WebSocket connections closed by message inspection (or oversize messages forwarded unread on a recording route), by reason.",
}, []string{"route", "reason"})

// MiddlewareRateLimitRejectedTotal counts requests rejected by rate limiter.
var MiddlewareRateLimitRejectedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_ratelimit_rejected_total",
	Help: "Total requests rejected by rate limiter.",
}, []string{"route", "limiter_type"})

// MiddlewareRateLimitRemainingQuota tracks remaining rate limit quota.
var MiddlewareRateLimitRemainingQuota = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "gateon_middleware_ratelimit_remaining_quota",
	Help: "Remaining rate limit quota.",
}, []string{"route"})

// MiddlewareWAFBlockedTotal counts requests blocked by WAF.
var MiddlewareWAFBlockedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_waf_blocked_total",
	Help: "Total requests blocked by WAF.",
}, []string{"route", "rule_id"})

// MiddlewareWAFUninspectedResponsesTotal counts responses whose body the WAF
// could not read, so the data-leak rules did not run on them.
//
// This is a coverage metric, not a threat metric, and the distinction is the
// point of having it. A response that was inspected and found clean and a
// response nobody could read look identical in every other signal gateon emits
// — the same 200, no threat record, no block — so without this an operator
// reads silence as coverage. It is the one number that says how much of the
// traffic the control actually saw.
//
// Both labels are closed: the route is operator-named and finite, and the
// reason comes from a fixed vocabulary in the middleware.
var MiddlewareWAFUninspectedResponsesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_waf_uninspected_responses_total",
	Help: "Responses whose body the WAF could not inspect, by route and reason.",
}, []string{"route", "reason"})

// MiddlewareWAFShedLargeBodiesTotal counts large request bodies the WAF
// refused with 503 because every large-body inspection slot stayed taken.
// A steady rate here on legitimate traffic means the tier's
// WAFMaxLargeBodyInspections is too low for the host; a burst is a flood
// being shed. The route label is operator-named and finite.
var MiddlewareWAFShedLargeBodiesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_waf_shed_large_bodies_total",
	Help: "Large request bodies refused with 503 because no inspection slot was free, by route.",
}, []string{"route"})

// MiddlewareCompressBrotliFallbacksTotal counts responses a client asked for
// as br that were sent gzip or unencoded because every brotli encoder slot was
// in use (ADR 0073). A steady rate on ordinary traffic means the tier's
// CompressMaxBrotliEncoders is low for the host; the response still went out.
var MiddlewareCompressBrotliFallbacksTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "gateon_middleware_compress_brotli_fallbacks_total",
	Help: "Responses offered br that were sent gzip or unencoded because no brotli encoder slot was free.",
})

// MiddlewareWAFWouldBlockTotal counts requests an audit-only WAF declined to
// refuse but would have refused if it were enforcing.
//
// This is what makes audit-only usable as a measurement rather than a switch.
// An operator turning the WAF on for the first time needs to know what it would
// cost them before it costs them, and until this counter existed there was no
// way to find out: audit-only produced a 200 and an entry in a threat list, and
// nothing anywhere said "this many real users would have seen a block page".
// Deployments therefore either enforced blind or left detection on forever.
//
// Cardinality is bounded the same way MiddlewareWAFBlockedTotal is — routes are
// configuration and rule ids come from a fixed ruleset — with phase adding a
// constant factor of two.
var MiddlewareWAFWouldBlockTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_waf_would_block_total",
	Help: "Total requests an audit-only WAF would have blocked if enforcing.",
}, []string{"route", "rule_id", "phase"})

// MiddlewareFastPathBlockedTotal counts requests blocked by fast-path security checks.
var MiddlewareFastPathBlockedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_fast_path_blocked_total",
	Help: "Total requests blocked by fast-path security checks.",
}, []string{"route", "check_type"})

// MiddlewareCacheHitsTotal counts cache hits.
var MiddlewareCacheHitsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_cache_hits_total",
	Help: "Total cache hits.",
}, []string{"route"})

// MiddlewareCacheMissesTotal counts cache misses.
var MiddlewareCacheMissesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_cache_misses_total",
	Help: "Total cache misses.",
}, []string{"route"})

// MiddlewareCacheEvictionTotal counts cache evictions.
var MiddlewareCacheEvictionTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_cache_eviction_total",
	Help: "Total cache evictions.",
}, []string{"route"})

// MiddlewareAuthFailuresTotal counts authentication/authorization failures.
var MiddlewareAuthFailuresTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_auth_failures_total",
	Help: "Total authentication/authorization failures.",
}, []string{"route", "auth_type"})

// CircuitBreakerState is 1 for the state a route's circuit breaker is in and 0
// for the other two ("closed", "open", "half-open"). The dashboard's open and
// half-open circuit tiles are summed from it; they read a family nothing
// registered, so they showed zero whatever the breakers were doing.
var CircuitBreakerState = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "gateon_circuit_breaker_state",
	Help: "Route circuit breaker state (1 = the breaker is in this state).",
}, []string{"route", "state"})

// CircuitBreakerStateChangesTotal counts circuit breaker state transitions.
var CircuitBreakerStateChangesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_circuit_breaker_state_changes_total",
	Help: "Total circuit breaker state transitions.",
}, []string{"route", "target", "from_state", "to_state"})

// RetriesTotal counts retry attempts per route.
var RetriesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_retries_total",
	Help: "Total retry attempts.",
}, []string{"route", "outcome"})

// TLSACMERenewalsTotal counts ACME certificate renewal attempts.
var TLSACMERenewalsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_tls_acme_renewals_total",
	Help: "Total ACME certificate renewal attempts.",
}, []string{"domain", "outcome"})

// MiddlewareCompressBytesTotalIn counts pre-compression bytes.
var MiddlewareCompressBytesTotalIn = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_compress_bytes_in_total",
	Help: "Total bytes before compression.",
}, []string{"route"})

// MiddlewareCompressBytesTotalOut counts post-compression bytes.
var MiddlewareCompressBytesTotalOut = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_compress_bytes_out_total",
	Help: "Total bytes after compression.",
}, []string{"route"})

// MiddlewareTurnstileTotal counts Turnstile verification outcomes.
var MiddlewareTurnstileTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_turnstile_total",
	Help: "Total Turnstile challenge outcomes.",
}, []string{"route", "outcome"})

// MiddlewareBotManagementTotal counts bot management outcomes.
var MiddlewareBotManagementTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_bot_management_total",
	Help: "Total bot management challenge outcomes.",
}, []string{"route", "outcome"})

// MiddlewareFileSecurityBlockedTotal counts requests blocked by file security.
var MiddlewareFileSecurityBlockedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_file_security_blocked_total",
	Help: "Total requests blocked by file security.",
}, []string{"route", "reason"})

// MiddlewareAdvancedSecurityBlockedTotal counts requests blocked by advanced security.
var MiddlewareAdvancedSecurityBlockedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_advanced_security_blocked_total",
	Help: "Total requests blocked by advanced security.",
}, []string{"route", "threat_type"})

// MiddlewareDeceptionBlockedTotal counts requests blocked by deception (honeypot).
var MiddlewareDeceptionBlockedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_deception_blocked_total",
	Help: "Total requests blocked by deception.",
}, []string{"route", "trap_type"})

// ActiveThreatsTotal counts detected but not yet mitigated threats.
var ActiveThreatsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_active_threats_total",
	Help: "Total number of active (detected but not mitigated) threats.",
}, []string{"category", "severity"})

// MitigatedThreatsTotal counts mitigated threats by category and severity.
var MitigatedThreatsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_mitigated_threats_total",
	Help: "Total number of mitigated threats by category and severity.",
}, []string{"category", "severity", "action"})

// BotMitigationTotal counts bot mitigation by specific signal.
var BotMitigationTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_bot_mitigation_total",
	Help: "Total bot mitigation events by signal.",
}, []string{"signal"})

// ThreatsDroppedTotal counts threats the telemetry writer never received: its
// intake was full, and the threat was dropped rather than make a request wait
// (RecordSecurityThreat). Each is a threat missing from the store, the audit
// log and every count read from them; a dashboard quiet during an attack
// with this rising is the writer falling behind, not a quiet attack.
var ThreatsDroppedTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "gateon_threats_dropped_total",
	Help: "Security threats dropped because the telemetry writer's intake was full.",
})

// EbpfDroppedPacketsTotal counts packets dropped at the eBPF/XDP level.
var EbpfDroppedPacketsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_ebpf_dropped_packets_total",
	Help: "Total number of packets dropped by eBPF/XDP.",
}, []string{"reason"})

// MiddlewareGeoIPBlockedTotal counts GeoIP blocks by country.
var MiddlewareGeoIPBlockedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_geoip_blocked_total",
	Help: "Total requests blocked by GeoIP.",
}, []string{"route", "country"})

// MiddlewareHMACFailuresTotal counts HMAC verification failures.
var MiddlewareHMACFailuresTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_middleware_hmac_failures_total",
	Help: "Total HMAC verification failures.",
}, []string{"route"})

// RequestsByIPTotal counts HTTP requests by client IP.
var RequestsByIPTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_requests_by_ip_total",
	Help: "Total number of HTTP requests by client IP.",
}, []string{"ip"})

// RequestBytesByIPTotal counts request/response bytes by client IP and direction.
var RequestBytesByIPTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_request_bytes_by_ip_total",
	Help: "Total bytes transferred by client IP and direction (in/out).",
}, []string{"ip", "direction"})

// perIPMetricsEnabled gates the per-client-IP Prometheus series above. It is
// disabled by default: the "ip" label is unbounded, so under many distinct
// clients (worst during a DDoS, exactly when the gateway must survive) these
// CounterVecs grow without bound and leak memory. The bounded GetAggregator,
// Count-Min Sketch, and heavy-hitter structures already provide per-IP
// analytics for the dashboard. Opt in with GATEON_PER_IP_METRICS=1 (or =true)
// for short-lived debugging on a trusted, low-cardinality network.
var perIPMetricsEnabled = func() bool {
	switch os.Getenv("GATEON_PER_IP_METRICS") {
	case "1", "true", "TRUE", "True":
		return true
	default:
		return false
	}
}()

// PerIPMetricsEnabled reports whether per-client-IP Prometheus metrics are exported.
func PerIPMetricsEnabled() bool { return perIPMetricsEnabled }

// RequestsByCountryTotal counts HTTP requests by country.
var RequestsByCountryTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_requests_by_country_total",
	Help: "Total number of HTTP requests by country.",
}, []string{"country"})

// RequestBytesByCountryTotal counts request/response bytes by country and direction.
var RequestBytesByCountryTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_request_bytes_by_country_total",
	Help: "Total bytes transferred by country and direction (in/out).",
}, []string{"country", "direction"})

// RequestsByDomainTotal counts HTTP requests by domain.
var RequestsByDomainTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_requests_by_domain_total",
	Help: "Total number of HTTP requests by domain.",
}, []string{"domain"})

// RequestBytesByDomainTotal counts request/response bytes by domain and direction.
var RequestBytesByDomainTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_request_bytes_by_domain_total",
	Help: "Total bytes transferred by domain and direction (in/out).",
}, []string{"domain", "direction"})

// RequestsByProtocolTotal counts HTTP requests by protocol (http1, http2, http3).
var RequestsByProtocolTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateon_requests_by_protocol_total",
	Help: "Total number of HTTP requests by protocol.",
}, []string{"protocol"})

// ConfigReloadsTotal counts configuration reloads.
var ConfigReloadsTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "gateon_config_reloads_total",
	Help: "Total number of configuration reloads.",
})

// ProxyCacheInvalidationsTotal counts proxy cache invalidation events.
var ProxyCacheInvalidationsTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "gateon_proxy_cache_invalidations_total",
	Help: "Total proxy cache invalidation events.",
})

// --- Gauges ---

// ActiveSuspiciousSessionsTotal tracks the number of active suspicious client sessions.
var ActiveSuspiciousSessionsTotal = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "gateon_active_suspicious_sessions_total",
	Help: "Number of active client sessions with a low reputation score.",
})

// ActiveShunnedEntitiesTotal tracks the number of entities currently in the eBPF/XDP blocklists.
var ActiveShunnedEntitiesTotal = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "gateon_active_shunned_entities_total",
	Help: "Total number of entries currently in the eBPF/XDP blocklists.",
}, []string{"type"})

// ActiveAnomalyScoreAverage tracks the average anomaly score across all active clients.
var ActiveAnomalyScoreAverage = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "gateon_active_anomaly_score_average",
	Help: "Average anomaly score across all active clients.",
})

// ActiveUnverifiedClientsTotal tracks the number of clients currently in a challenge state.
var ActiveUnverifiedClientsTotal = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "gateon_active_unverified_clients_total",
	Help: "Number of clients currently in the JS Challenge or Captcha state.",
})

// --- Histograms ---

// RequestDurationSeconds observes request duration as a histogram with SLA-friendly buckets.
var RequestDurationSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
	Name:    "gateon_request_duration_seconds",
	Help:    "Histogram of request duration in seconds.",
	Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
}, []string{"route", "service", "method"})

// UpstreamConnectDurationSeconds observes upstream TCP connect duration.
var UpstreamConnectDurationSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
	Name:    "gateon_upstream_connect_duration_seconds",
	Help:    "Histogram of upstream connect duration in seconds.",
	Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5},
}, []string{"route", "target"})

// TLSHandshakeDurationSeconds observes TLS handshake duration.
var TLSHandshakeDurationSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
	Name:    "gateon_tls_handshake_duration_seconds",
	Help:    "Histogram of TLS handshake duration in seconds.",
	Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1},
}, []string{"entrypoint"})

// TTFBSeconds observes time-to-first-byte as a histogram.
var TTFBSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
	Name:    "gateon_ttfb_seconds",
	Help:    "Histogram of time-to-first-byte in seconds.",
	Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
}, []string{"route"})

// --- Gauges ---

// RequestsInFlight tracks currently in-flight requests per route.
var RequestsInFlight = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "gateon_requests_in_flight",
	Help: "Number of currently in-flight requests.",
}, []string{"route"})

// The entrypoint view: every request an HTTP entrypoint received, routed or
// not, by entrypoint. gateon_requests_total and its siblings count a request
// once, under its route or -- when no route took it -- under
// "gateon-<entrypoint>"; the entrypoint view used to live in those same
// families under that label, which counted every proxied request twice in any
// sum over them (OPS-N8, ADR 0061). It is its own family now, so a sum over
// either family counts each request once.
var (
	EntrypointRequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "gateon_entrypoint_requests_total",
		Help: "Requests each HTTP entrypoint received, routed or not, by status code.",
	}, []string{"entrypoint", "status_code"})

	EntrypointRequestDurationSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "gateon_entrypoint_request_duration_seconds",
		Help:    "Histogram of request duration at each HTTP entrypoint, routed or not, in seconds.",
		Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	}, []string{"entrypoint"})

	EntrypointRequestsInFlight = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "gateon_entrypoint_requests_in_flight",
		Help: "Requests each HTTP entrypoint is serving now, routed or not.",
	}, []string{"entrypoint"})
)

// ActiveConnections tracks active connections per target.
var ActiveConnections = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "gateon_active_connections",
	Help: "Number of active connections per target.",
}, []string{"target"})

// TargetHealth tracks target health (1=healthy, 0=unhealthy).
var TargetHealth = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "gateon_target_health",
	Help: "Health status of a target (1=healthy, 0=unhealthy).",
}, []string{"route", "target"})

// TLSCertificateExpirySeconds tracks TLS certificate expiry time in seconds since epoch.
var TLSCertificateExpirySeconds = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "gateon_tls_certificate_expiry_seconds",
	Help: "Expiry time of TLS certificate in seconds since Unix epoch.",
}, []string{"domain", "cert_name"})

// ConfigReloadTimestamp tracks the last configuration reload timestamp.
var ConfigReloadTimestamp = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "gateon_config_reload_timestamp_seconds",
	Help: "Unix timestamp of the last configuration reload.",
})

// UptimeSeconds tracks gateway uptime in seconds.
var UptimeSeconds = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "gateon_uptime_seconds",
	Help: "Gateway uptime in seconds.",
})

// OpenFileDescriptors tracks current open file descriptors.
var OpenFileDescriptors = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "gateon_open_file_descriptors",
	Help: "Current number of open file descriptors.",
})

// SQLiteWALSize tracks the size of the SQLite WAL file.
var SQLiteWALSize = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "gateon_sqlite_wal_size",
	Help: "Current size of the SQLite WAL file in bytes.",
}, []string{"database"})

var (
	startTime        time.Time
	startTimeOnce    sync.Once
	systemGaugesOnce sync.Once

	// System metrics gauges (global so they can be accessed by GetSystemStats)
	goroutinesGauge      prometheus.Gauge
	memoryAllocGauge     prometheus.Gauge
	memoryTotalGauge     prometheus.Gauge
	memorySysGauge       prometheus.Gauge
	cpuUsageGauge        prometheus.Gauge
	memoryUsageGauge     prometheus.Gauge
	storageUsageGauge    prometheus.Gauge
	storageTotalGauge    prometheus.Gauge
	storageUsagePctGauge prometheus.Gauge

	// Latest values for API
	lastCPUUsage     atomic.Pointer[float64]
	lastMemoryUsage  atomic.Pointer[float64]
	lastStorageUsage atomic.Pointer[float64]
	lastStorageTotal atomic.Pointer[float64]
	lastStoragePct   atomic.Pointer[float64]

	// Latest Go runtime sample, published by the collector below.
	//
	// These exist so no request path calls runtime.ReadMemStats. It stops the
	// world, and four endpoints were each calling it per request: three
	// dashboard pollers could pause the gateway three times to answer three
	// questions about the same instant — and still disagree, because each read
	// happened at a different one. The collector already samples this for its
	// gauges, so publishing what it read costs nothing and makes every endpoint
	// quote the same number.
	lastMemAlloc      atomic.Uint64
	lastMemSys        atomic.Uint64
	lastMemTotalAlloc atomic.Uint64
	lastGoroutines    atomic.Int64
)

// InitStartTime records the gateway start time for uptime tracking.
func InitStartTime() {
	startTimeOnce.Do(func() {
		startTime = time.Now()
	})
}

// GetStartTime returns the gateway start time.
func GetStartTime() time.Time {
	return startTime
}

// SystemStats holds current system-level metrics.
type SystemStats struct {
	CPUUsage            float64
	MemoryUsagePercent  float64
	StorageUsagePercent float64
	StorageUsageBytes   uint64
	StorageTotalBytes   uint64
	MemoryTotalBytes    uint64

	// Go runtime, from the collector's most recent sample. Every endpoint that
	// reports these reads them here, so /v1/status, /v1/diag/metrics and
	// /v1/diag/sys describe one instant rather than three.
	MemoryAllocBytes      uint64
	MemorySysBytes        uint64
	MemoryTotalAllocBytes uint64
	Goroutines            int
	UptimeSeconds         float64
}

// GetSystemStats returns the current system metrics.
func GetSystemStats() SystemStats {
	var stats SystemStats
	if v := lastCPUUsage.Load(); v != nil {
		stats.CPUUsage = *v
	}
	if v := lastMemoryUsage.Load(); v != nil {
		stats.MemoryUsagePercent = *v
	}
	if v := lastStoragePct.Load(); v != nil {
		stats.StorageUsagePercent = *v
	}
	if v := lastStorageUsage.Load(); v != nil {
		stats.StorageUsageBytes = uint64(*v)
	}
	if v := lastStorageTotal.Load(); v != nil {
		stats.StorageTotalBytes = uint64(*v)
	}
	if v, err := mem.VirtualMemory(); err == nil {
		stats.MemoryTotalBytes = v.Total
	}
	stats.MemoryAllocBytes = lastMemAlloc.Load()
	stats.MemorySysBytes = lastMemSys.Load()
	stats.MemoryTotalAllocBytes = lastMemTotalAlloc.Load()
	stats.Goroutines = int(lastGoroutines.Load())
	if !startTime.IsZero() {
		stats.UptimeSeconds = time.Since(startTime).Seconds()
	}

	// Before the collector's first tick the runtime fields are zero, which would
	// render as "0 goroutines" rather than "not known yet". Reading them once
	// here is bounded — it happens at most until the first tick — and keeps the
	// first dashboard load after a restart from showing an empty machine.
	if stats.Goroutines == 0 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		stats.MemoryAllocBytes = m.Alloc
		stats.MemorySysBytes = m.Sys
		stats.MemoryTotalAllocBytes = m.TotalAlloc
		stats.Goroutines = runtime.NumGoroutine()
	}
	return stats
}

// StartSystemMetricsCollector starts a background goroutine that periodically updates
// system-level gauges (uptime, goroutines, memory). It stops when ctx is cancelled.
func StartSystemMetricsCollector(stop <-chan struct{}) {
	// The gauges register with the default Prometheus registry, which panics on
	// a duplicate name, so they are created once per process. The collector is
	// started once at boot in production; registering unconditionally meant a
	// second call -- a test running the package at -count>1 -- panicked
	// "duplicate metrics collector registration attempted", so the package
	// could not be run repeatedly under the race detector.
	systemGaugesOnce.Do(registerSystemGauges)

	collectAndServe(stop)
}

// registerSystemGauges creates the system gauges and registers them with the
// default registry. Called once, through systemGaugesOnce.
func registerSystemGauges() {
	goroutinesGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateon_goroutines",
		Help: "Current number of goroutines.",
	})
	memoryAllocGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateon_memory_alloc_bytes",
		Help: "Current heap allocation in bytes.",
	})
	memoryTotalGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateon_memory_total_alloc_bytes",
		Help: "Total heap allocations over lifetime in bytes.",
	})
	memorySysGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateon_memory_sys_bytes",
		Help: "Total memory obtained from the OS in bytes.",
	})
	cpuUsageGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateon_cpu_usage_percent",
		Help: "Current system CPU usage percentage.",
	})
	memoryUsageGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateon_memory_usage_percent",
		Help: "Current system memory usage percentage.",
	})
	storageUsageGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateon_storage_usage_bytes",
		Help: "Current system storage usage in bytes.",
	})
	storageTotalGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateon_storage_total_bytes",
		Help: "Total system storage in bytes.",
	})
	storageUsagePctGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateon_storage_usage_percent",
		Help: "Current system storage usage percentage.",
	})
}

// collectAndServe collects the system metrics once, then on a ticker until
// stop is closed. The gauges it sets are registered by registerSystemGauges.
func collectAndServe(stop <-chan struct{}) {
	proc, _ := process.NewProcess(int32(os.Getpid()))
	collect := func() { collectSystemMetrics(proc) }

	// Initial collection
	collect()

	ticker := time.NewTicker(10 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				collect()
			case <-stop:
				return
			}
		}
	}()
}

// collectSystemMetrics takes one sample of the process and system gauges. proc
// may be nil when the process could not be opened; its file-descriptor count is
// then skipped.
func collectSystemMetrics(proc *process.Process) {
	if !startTime.IsZero() {
		UptimeSeconds.Set(time.Since(startTime).Seconds())
	}
	goroutines := runtime.NumGoroutine()
	goroutinesGauge.Set(float64(goroutines))
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	memoryAllocGauge.Set(float64(m.Alloc))
	memoryTotalGauge.Set(float64(m.TotalAlloc))
	memorySysGauge.Set(float64(m.Sys))

	// Publish the same sample the gauges just took, so the REST endpoints
	// answer from it instead of stopping the world again for their own.
	lastGoroutines.Store(int64(goroutines))
	lastMemAlloc.Store(m.Alloc)
	lastMemSys.Store(m.Sys)
	lastMemTotalAlloc.Store(m.TotalAlloc)

	// System-wide metrics
	if v, err := mem.VirtualMemory(); err == nil {
		memoryUsageGauge.Set(v.UsedPercent)
		lastMemoryUsage.Store(new(v.UsedPercent))
	}
	if c, err := cpu.Percent(0, false); err == nil && len(c) > 0 {
		cpuUsageGauge.Set(c[0])
		lastCPUUsage.Store(new(c[0]))
	}
	if d, err := disk.Usage("/"); err == nil {
		storageUsageGauge.Set(float64(d.Used))
		storageTotalGauge.Set(float64(d.Total))
		storageUsagePctGauge.Set(d.UsedPercent)
		lastStorageUsage.Store(new(float64(d.Used)))
		lastStorageTotal.Store(new(float64(d.Total)))
		lastStoragePct.Store(new(d.UsedPercent))
	}

	// Process-specific metrics
	if proc != nil {
		if n, err := proc.NumFDs(); err == nil {
			OpenFileDescriptors.Set(float64(n))
		}
	}

	// SQLite WAL metrics - optimized to check only specific files
	for _, dbFile := range []string{"gateon.db"} {
		walPath := dbFile + "-wal"
		if info, err := os.Stat(walPath); err == nil && !info.IsDir() {
			SQLiteWALSize.WithLabelValues(dbFile).Set(float64(info.Size()))
		}
	}

	// Reputation metrics
	UpdateReputationMetrics()
}

// A Prometheus label value taken from a request is a map key an attacker
// chooses. MetricVec keeps every series it has ever seen for the life of the
// process -- nothing in this tree calls Reset or DeleteLabelValues on the
// request-path vectors -- so an unbounded label is a remote OOM with no
// authentication required.
//
// Measured on the real server before these bounds existed: 200,000 distinct
// Host values cost 275.8 MiB (1,446 B per value, three series each), and a
// 60 KB Host is legal under the 1 MiB header cap, at 133 KB of permanent heap
// per request. Roughly fifteen thousand ordinary GETs exhausted the 2 GB
// target host. Novel method tokens were cheaper still by bandwidth: 2,319 B
// per token, about 45 MB of traffic to the same end.
//
// The per-IP series next to these were already recognised as this bug and put
// behind GATEON_PER_IP_METRICS. The domain and method labels never got the
// same treatment; they do now, by capping distinct values rather than by
// switching the metric off, so an ordinary deployment keeps its per-domain
// breakdown and only a deployment under cardinality attack loses detail.

// LabelOverflow is the value recorded once a bounded label has seen its
// maximum number of distinct values. A single series absorbs the rest, so the
// metric stays readable and the memory stops growing.
const LabelOverflow = "other"

// maxDistinctDomains bounds the per-domain series. A gateway fronting more
// than this many real virtual hosts is well outside the deployment this
// product targets, and the overflow bucket keeps the total correct even then.
const maxDistinctDomains = 2000

// maxLabelValueBytes caps the *length* of a retained label value, which is a
// separate axis from how many are retained and was missed the first time this
// was bounded.
//
// Go's server accepts a header set up to MaxHeaderBytes (1 MiB here), and
// nothing in this tree limits the length of a URI, a Host or a path -- there is
// no StatusRequestURITooLong anywhere. So a single request can carry a 200 KB
// Host, and capping only the count left 2000 x 200 KB of permanently pinned
// strings: about 400 MB on a 2 GB host, against the 1,446 B per value this
// code originally claimed.
//
// 253 is the maximum length of a DNS name, so a real Host is never truncated
// and only a fabricated one is.
const maxLabelValueBytes = 253

// truncateLabel bounds a label value's length, marking it so a reader can see
// the value was cut rather than wondering why a domain looks malformed.
func truncateLabel(v string) string {
	if len(v) <= maxLabelValueBytes {
		return v
	}
	return v[:maxLabelValueBytes] + "~"
}

// boundedLabels admits a fixed number of distinct values and folds the rest
// into LabelOverflow.
//
// Deliberately never evicts. Eviction would let an attacker displace the real
// domains an operator watches, turning a memory bug into an observability one;
// admitting the first N and bucketing the rest keeps whatever the gateway saw
// first, which in practice is the configured traffic.
type boundedLabels struct {
	max  int
	seen sync.Map
	n    atomic.Int64
}

func (b *boundedLabels) value(v string) string {
	if v == "" {
		return labelUnknown
	}
	// Length first: a 200 KB value that is admitted under the count budget is
	// 200 KB pinned for the life of the process.
	v = truncateLabel(v)
	if _, ok := b.seen.Load(v); ok {
		return v
	}
	if b.n.Load() >= int64(b.max) {
		return LabelOverflow
	}
	// A race here can admit a few values past max, which is harmless: the
	// bound is a ceiling on growth, not an exact quota.
	if _, loaded := b.seen.LoadOrStore(v, struct{}{}); !loaded {
		b.n.Add(1)
	}
	return v
}

var domainLabels = &boundedLabels{max: maxDistinctDomains}

// DomainLabel bounds a Host-derived metric label.
func DomainLabel(domain string) string { return domainLabels.value(domain) }

// knownMethods is the closed set of HTTP methods worth their own series. Go's
// server accepts any RFC 7230 token as a method, so without this a client can
// mint a series per request with a five-byte request line.
var knownMethods = map[string]struct{}{
	http.MethodGet: {}, http.MethodHead: {}, http.MethodPost: {},
	http.MethodPut: {}, http.MethodPatch: {}, http.MethodDelete: {},
	http.MethodConnect: {}, http.MethodOptions: {}, http.MethodTrace: {},
	// Not in net/http's constants but routinely proxied.
	"PROPFIND": {}, "PROPPATCH": {}, "MKCOL": {}, "COPY": {}, "MOVE": {},
	"LOCK": {}, "UNLOCK": {}, "REPORT": {}, "SEARCH": {},
}

// MethodLabel folds any method outside the known set into LabelOverflow.
func MethodLabel(method string) string {
	if _, ok := knownMethods[method]; ok {
		return method
	}
	return LabelOverflow
}
