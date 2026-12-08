// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/gsoultan/gateon/internal/ai"
	"github.com/gsoultan/gateon/internal/ai/advisory"
	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/ebpf"
	"github.com/gsoultan/gateon/internal/httputil"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/gsoultan/gateon/internal/middleware"
	"github.com/gsoultan/gateon/internal/middleware/security"
	"github.com/gsoultan/gateon/internal/middleware/security/identity"
	wafmw "github.com/gsoultan/gateon/internal/middleware/security/waf"
	"github.com/gsoultan/gateon/internal/resource"
	"github.com/gsoultan/gateon/internal/security/posture"
	"github.com/gsoultan/gateon/internal/security/waf"
	"github.com/gsoultan/gateon/internal/selfupdate"
	"github.com/gsoultan/gateon/internal/selfupdate/upgrade"
	"github.com/gsoultan/gateon/internal/telemetry"
	"github.com/gsoultan/gateon/internal/telemetry/repid"
	gtls "github.com/gsoultan/gateon/internal/tls"
	"github.com/gsoultan/gateon/pkg/proxy"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func (s *ApiService) GetDiagnostics(ctx context.Context, _ *gateonv1.GetDiagnosticsRequest) (*gateonv1.GetDiagnosticsResponse, error) {
	entrypoints := s.EntryPoints.List(ctx)
	routes := s.Routes.List(ctx)
	services := s.Services.List(ctx)
	middlewares := s.Middlewares.List(ctx)

	// Build lookup maps
	serviceMap := make(map[string]*gateonv1.Service)
	for _, svc := range services {
		serviceMap[svc.Id] = svc
	}

	middlewareMap := make(map[string]*gateonv1.Middleware)
	for _, mw := range middlewares {
		middlewareMap[mw.Id] = mw
	}

	// Group routes by entrypoint
	epToRoutes := make(map[string][]*gateonv1.Route)
	for _, rt := range routes {
		for _, epID := range rt.Entrypoints {
			epToRoutes[epID] = append(epToRoutes[epID], rt)
		}
	}

	epNames := make(map[string]string)
	for _, ep := range entrypoints {
		epNames[ep.Id] = ep.Name
	}

	var (
		diagEPs         []*gateonv1.EntryPointDiagnostic
		anomalies       []*gateonv1.Anomaly
		systemInfo      *gateonv1.SystemInfo
		deps            []*gateonv1.DependencyHealth
		diagErrors      []*gateonv1.HandshakeError
		threats         []*telemetry.SecurityThreat
		userMitigations []telemetry.UserMitigation
		totalUserMit    int
		totalIPMit      int
	)

	g, gctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		diagEPs = s.buildEntryPointDiagnostics(entrypoints, epToRoutes, serviceMap, middlewareMap)
		return nil
	})

	g.Go(func() error {
		anomalies = s.publishedAnomalies(gctx, routes)
		return nil
	})

	g.Go(func() error {
		// Use lite variant to avoid request/response body blobs which are huge and slow
		threats = telemetry.GetSecurityThreatsLite(gctx, 50, 0, nil)
		return nil
	})

	g.Go(func() error {
		// Fetch user mitigations from the new dedicated table
		userMitigations, totalUserMit = telemetry.GetUserMitigations(gctx, 50, 0)
		return nil
	})

	g.Go(func() error {
		// Fetch IP mitigations count
		_, totalIPMit = telemetry.GetIPMitigations(gctx, 1, 0)
		return nil
	})

	g.Go(func() error {
		systemInfo = s.getSystemInfo(gctx)
		return nil
	})

	g.Go(func() error {
		deps = s.checkDependencies(gctx)
		return nil
	})

	g.Go(func() error {
		diagErrors = s.getRecentTLSErrors(epNames)
		return nil
	})

	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Add recently mitigated threats from database to ensure they show up in Diagnostics
	// even if they are no longer producing traces (e.g. shunned at XDP level)
	seen := make(map[string]bool)
	for _, a := range anomalies {
		seen[a.Source+a.Type] = true
	}

	for _, t := range threats {
		if t.ActionTaken == telemetry.ActionBlocked ||
			t.ActionTaken == telemetry.ActionChallenged ||
			t.ActionTaken == telemetry.ActionShunned {
			if !seen[t.SourceIP+t.Type] {
				anomalies = append(anomalies, s.threatToAnomaly(ctx, t))
				seen[t.SourceIP+t.Type] = true
			}
		}
	}

	// Add user mitigations
	for _, m := range userMitigations {
		if !seen[m.Fingerprint+m.Type] {
			anomalies = append(anomalies, &gateonv1.Anomaly{
				Source:         m.Fingerprint,
				Type:           m.Type,
				Mitigated:      true,
				Timestamp:      m.MitigatedAt.Format(time.RFC3339),
				Description:    m.Reason,
				Category:       m.Category,
				Severity:       severityHigh,
				ActionTaken:    telemetry.ActionBlocked,
				Recommendation: "User/Fingerprint is mitigated based on threat intelligence.",
			})
			seen[m.Fingerprint+m.Type] = true
		}
	}

	// Sort anomalies by score (descending) then timestamp (descending)
	// to ensure critical/important ones are on the first page.
	slices.SortFunc(anomalies, func(a, b *gateonv1.Anomaly) int {
		if a.Score != b.Score {
			return cmp.Compare(b.Score, a.Score)
		}
		return cmp.Compare(b.Timestamp, a.Timestamp)
	})

	return &gateonv1.GetDiagnosticsResponse{
		Entrypoints:      diagEPs,
		RecentTlsErrors:  diagErrors,
		System:           systemInfo,
		Anomalies:        anomalies,
		Dependencies:     deps,
		TotalMitigations: int32(totalUserMit + totalIPMit + s.kernelThrottleCount()),
	}, nil
}

// publishedAnomalies returns the caller's own copy of the latest detection pass.
//
// A copy, because GetDiagnostics appends recent threats to what it gets and
// sorts it, and every dashboard's watch stream calls it every five seconds:
// handed the published slice itself, two dashboards were two goroutines
// permuting one array while the other iterated it.
//
// Until the analysis loop publishes its first pass, one pass is run for all
// the callers waiting on it and published, rather than one per request -- each
// watch stream used to run a whole pass inline on every tick. It runs detached
// from the request that started it, since the others share its result.
func (s *ApiService) publishedAnomalies(ctx context.Context, routes []*gateonv1.Route) []*gateonv1.Anomaly {
	if cached := s.anomaliesCache.Load(); cached != nil {
		return slices.Clone(*cached)
	}
	v, _, _ := s.coldAnomalies.Do("anomalies", func() (any, error) {
		if cached := s.anomaliesCache.Load(); cached != nil {
			return *cached, nil
		}
		pass := s.detectAnomalies(context.WithoutCancel(ctx), routes)
		s.anomaliesCache.CompareAndSwap(nil, &pass)
		return pass, nil
	})
	pass, _ := v.([]*gateonv1.Anomaly)
	return slices.Clone(pass)
}

func (s *ApiService) buildEntryPointDiagnostics(
	entrypoints []*gateonv1.EntryPoint,
	epToRoutes map[string][]*gateonv1.Route,
	serviceMap map[string]*gateonv1.Service,
	middlewareMap map[string]*gateonv1.Middleware,
) []*gateonv1.EntryPointDiagnostic {
	diagEPs := make([]*gateonv1.EntryPointDiagnostic, 0, len(entrypoints))

	for _, ep := range entrypoints {
		stats := telemetry.GlobalDiagnostics.GetEPStats(ep.Id)

		d := &gateonv1.EntryPointDiagnostic{
			Id:                ep.Id,
			Name:              ep.Name,
			Address:           ep.Address,
			Type:              ep.Type.String(),
			Listening:         true,
			TotalConnections:  stats.TotalConnections,
			ActiveConnections: stats.ActiveConnections,
			LastError:         stats.LastError,
		}

		for _, rt := range epToRoutes[ep.Id] {
			rd := s.buildRouteDiagnostic(rt, serviceMap, middlewareMap)
			d.Routes = append(d.Routes, rd)
		}

		diagEPs = append(diagEPs, d)
	}
	return diagEPs
}

func (s *ApiService) buildRouteDiagnostic(
	rt *gateonv1.Route,
	serviceMap map[string]*gateonv1.Service,
	middlewareMap map[string]*gateonv1.Middleware,
) *gateonv1.RouteDiagnostic {
	rd := &gateonv1.RouteDiagnostic{
		Id:        rt.Id,
		Name:      rt.Name,
		Rule:      rt.Rule,
		ServiceId: rt.ServiceId,
		Healthy:   !rt.Disabled,
	}

	if rt.Disabled {
		rd.Error = "Route is disabled"
	}

	if svc, ok := serviceMap[rt.ServiceId]; ok {
		rd.ServiceName = svc.Name
		if s.RouteStatsProvider != nil && !rt.Disabled {
			targetStats := s.RouteStatsProvider(rt.Id)
			rd.ServiceHealthy = true
			if len(targetStats) > 0 {
				if !slices.ContainsFunc(targetStats, func(ts proxy.TargetStats) bool { return ts.Alive }) {
					rd.ServiceHealthy = false
					rd.Healthy = false
					rd.Error = "All backend targets are down"
				}
			} else {
				rd.ServiceHealthy = false
				rd.Healthy = false
				rd.Error = "No targets available for service"
			}
		}
	} else {
		rd.Healthy = false
		rd.Error = fmt.Sprintf("Service %s not found", rt.ServiceId)
	}

	for _, mwID := range rt.Middlewares {
		md := &gateonv1.MiddlewareDiagnostic{
			Id:      mwID,
			Healthy: true,
		}
		if mw, ok := middlewareMap[mwID]; ok {
			md.Name = mw.Name
			md.Type = mw.Type
		} else {
			md.Healthy = false
			md.Error = "Middleware not found"
			rd.Healthy = false
			rd.Error = fmt.Sprintf("Middleware %s not found", mwID)
		}
		rd.Middlewares = append(rd.Middlewares, md)
	}
	return rd
}

// RunSecurityAnalysisLoop periodically runs the anomaly/threat analysis engine
// so reputation, coordinated-scan and multi-IP detections are recorded
// continuously — not only while an operator has the Diagnostics page open
// (which is the only thing that used to trigger this analysis). Each pass
// records security threats via telemetry.RecordSecurityThreat, which feed the
// threat broadcaster -> correlation engine -> incidents pipeline. The loop exits
// when ctx is cancelled. A non-positive interval defaults to one minute.
func (s *ApiService) RunSecurityAnalysisLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}

	// Separate ticker for network checks (every 10 minutes)
	networkTicker := time.NewTicker(10 * time.Minute)
	defer networkTicker.Stop()

	// Initial network check
	s.refreshNetworkStatus(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-networkTicker.C:
			s.refreshNetworkStatus(ctx)
		case <-ticker.C:
			if s.Routes == nil {
				continue
			}
			routes := s.Routes.List(ctx)
			// Store results in cache so Diagnostics UI is instantaneous
			anomalies := s.detectAnomalies(ctx, routes)
			s.anomaliesCache.Store(&anomalies)
			s.throttleRepeatedFindings(anomalies)
		}
	}
}

// FindingLimiter turns repeated findings against an address into a kernel rate
// limit and forgets an address an operator released. The RL limiter
// (ai.ReinforcementLearningLimiter) is the one in production.
type FindingLimiter interface {
	// ProcessFinding records one observation of ip at confidence score, 0..1,
	// for the named reason.
	ProcessFinding(ip string, score float64, reason string)
	// Forget drops ip's history and lifts any limit it earned.
	Forget(ip string)
}

// throttlingFindingTypes are the findings that may end in a kernel rate limit,
// and what the operator is told the limit is for. Both require harmful traffic
// of every address they name: the Neural Sentinel an isolated client with harm
// evidence, Graph Intelligence a campaign of addresses each caught attacking.
var throttlingFindingTypes = map[string]string{
	neuralSentinelType:   "Neural Sentinel: harmful traffic unlike the other clients",
	graphCoordinatedType: "Graph Intelligence: one of a campaign's addresses",
}

// throttleObservation is one address's strongest finding in a pass.
type throttleObservation struct {
	confidence float64
	reason     string
}

// throttleRepeatedFindings reports this pass's Neural Sentinel and Graph
// Intelligence findings to the RL limiter: one observation per address, at the
// strongest finding's confidence.
//
// This replaces the loop's own throttle, which rate-limited every address such
// a finding scored above 80 to 100 packets a second the moment it appeared --
// one pass, one finding, no history. The RL limiter limits an address only
// after findings on repeated passes, renews the limit while they continue,
// lets it decay and lapse when they stop, and skips the mitigation allowlist.
// One observation per pass, because two findings about one address in the same
// pass are one piece of evidence seen twice, not repetition.
func (s *ApiService) throttleRepeatedFindings(anomalies []*gateonv1.Anomaly) {
	if s.Throttles == nil {
		return
	}
	strongest := make(map[string]throttleObservation)
	for _, a := range anomalies {
		reason, throttles := throttlingFindingTypes[a.GetType()]
		if !throttles {
			continue
		}
		confidence := math.Min(1, math.Max(0, a.GetScore()/100))
		for _, ip := range findingAddresses(a) {
			if confidence > strongest[ip].confidence {
				strongest[ip] = throttleObservation{confidence, reason}
			}
		}
	}
	for ip, o := range strongest {
		s.Throttles.ProcessFinding(ip, o.confidence, o.reason)
	}
}

// findingAddresses is every address a finding names: a Graph Intelligence
// cluster's members, or the Neural Sentinel's one. Anything that does not parse
// as an address is dropped.
func findingAddresses(a *gateonv1.Anomaly) []string {
	candidates := a.GetSourceIps()
	if len(candidates) == 0 {
		candidates = strings.Split(a.GetSource(), ",")
	}
	addresses := make([]string, 0, len(candidates))
	for _, ip := range candidates {
		if ip = strings.TrimSpace(ip); net.ParseIP(ip) != nil {
			addresses = append(addresses, ip)
		}
	}
	return addresses
}

func (s *ApiService) refreshNetworkStatus(ctx context.Context) {
	ip := getPublicIP(ctx)
	s.publicIPCache.Store(&ip)

	reachable, latency := isCloudflareReachable()
	s.cfReachableCache.Store(reachable)
	s.cfLatencyCache.Store(&latency)
}

func (s *ApiService) detectAnomalies(ctx context.Context, routes []*gateonv1.Route) []*gateonv1.Anomaly {
	mgmtHosts := s.getManagementHosts(ctx)

	var middlewares []*gateonv1.Middleware
	if s.Middlewares != nil {
		middlewares = s.Middlewares.List(ctx)
	}

	var globalCfg *gateonv1.GlobalConfig
	if s.Globals != nil {
		globalCfg = s.Globals.Get(ctx)
	}

	traces := analysisTraces(ctx)
	threats := telemetry.GetSecurityThreatsLite(ctx, 1000, 0, nil)
	engine := NewAnomalyAnalysisEngine(globalCfg, s.IPReputation)
	engine.SetLowPower(s.mlLowPowerActive(time.Now()))
	anomalies := engine.Analyze(ctx, &DiagnosticData{
		Traces:          traces,
		SecurityThreats: threats,
		Routes:          routes,
		Middlewares:     middlewares,
		ManagementHosts: mgmtHosts,
		TraceSampleRate: middleware.TraceSampleRate(),
	})
	return anomalies
}

// analysisTraceLimit is how many of the most recent traces one analysis pass
// reads.
const analysisTraceLimit = 1000

// analysisTraces is what one analysis pass reads from the trace store: the most
// recent traces, as summaries, newest first (Analyze puts them in order).
func analysisTraces(ctx context.Context) []*telemetry.TraceRecord {
	return telemetry.GetTracesFiltered(ctx, analysisTraceLimit, true)
}

func (s *ApiService) getManagementHosts(ctx context.Context) []string {
	mgmtHosts := []string{}
	if s.Globals != nil {
		if globalCfg := s.Globals.Get(ctx); globalCfg != nil && globalCfg.Management != nil {
			if globalCfg.Management.Bind != "" {
				if ip := net.ParseIP(globalCfg.Management.Bind); ip == nil {
					mgmtHosts = append(mgmtHosts, globalCfg.Management.Bind)
				}
			}
			mgmtHosts = append(mgmtHosts, globalCfg.Management.AllowedHosts...)
		}
	}
	return mgmtHosts
}

func (s *ApiService) getSystemInfo(ctx context.Context) *gateonv1.SystemInfo {
	// One shared runtime sample. This used to take its own, so the diagnostics
	// page could report a different memory figure and goroutine count than
	// /v1/status did a moment earlier, for the same process.
	sysStats := telemetry.GetSystemStats()
	uptime := time.Duration(sysStats.UptimeSeconds * float64(time.Second)).Round(time.Second).String()

	cfReachable := s.cfReachableCache.Load()

	var ebpfStats *gateonv1.EbpfStats
	if s.EbpfManager != nil {
		if stats, err := s.EbpfManager.GetMapStats(); err == nil {
			// Enabled reflects whether the XDP program is actually attached, not
			// merely that a manager object exists — otherwise the UI would show
			// "enabled" while the kernel offload is silently absent and the drop
			// counters sit at zero.
			ebpfStats = &gateonv1.EbpfStats{
				Enabled:         stats.Attached,
				ShunnedIpsCount: int32(stats.ShunnedIPsCount),
				DroppedPackets:  stats.DroppedPackets,
			}
		}
	}

	publicIP := "unknown"
	if p := s.publicIPCache.Load(); p != nil {
		publicIP = *p
	}

	titanStats := &gateonv1.TitanStats{}
	if s.PhantomCore != nil {
		enabled, engine, ports := s.PhantomCore.GetStatus()
		titanStats.PhantomEnabled = enabled
		titanStats.PhantomEngine = engine
		titanStats.ActivePhantomPorts = int32(ports)
	}
	titanStats.AiPredictorEnabled = ai.GlobalPredictor() != nil
	titanStats.AiModelStatus = ai.ActiveModel()
	titanStats.AiPolicyServiceCount = s.countPredictiveServices(ctx)
	if s.EbpfManager != nil {
		if stats, err := s.EbpfManager.GetMapStats(); err == nil {
			titanStats.ShunnedIpCount = int32(stats.ShunnedIPsCount)
		}
	}
	titanStats.PqcEnabled = gtls.OffersPostQuantumKeyExchange()

	if s.Governor != nil {
		titanStats.Governor = governorStats(s.Governor.Status())
	}

	return &gateonv1.SystemInfo{
		PublicIp:            publicIP,
		CloudflareReachable: cfReachable,
		Uptime:              uptime,
		Goroutines:          int64(sysStats.Goroutines),
		MemoryUsage:         fmt.Sprintf("%.2f MB", float64(sysStats.MemoryAllocBytes)/1024/1024),
		CpuUsage:            fmt.Sprintf("%.1f%%", sysStats.CPUUsage),
		Version:             s.Version,
		Gossip:              telemetry.GetGossipStatus(),
		Ebpf:                ebpfStats,
		Titan:               titanStats,
	}
}

func (s *ApiService) checkDependencies(ctx context.Context) []*gateonv1.DependencyHealth {
	cfReachable := s.cfReachableCache.Load()
	cfLatency := time.Duration(0)
	if p := s.cfLatencyCache.Load(); p != nil {
		cfLatency = *p
	}

	deps := []*gateonv1.DependencyHealth{
		{
			Name:      "Internet (Cloudflare)",
			Healthy:   cfReachable,
			LatencyMs: cfLatency.String(),
		},
	}

	dbStart := time.Now()
	if err := telemetry.PingStore(ctx); err != nil {
		deps = append(deps, &gateonv1.DependencyHealth{
			Name: "Database", Healthy: false, Error: err.Error(),
			LatencyMs: time.Since(dbStart).String(),
		})
	} else {
		deps = append(deps, &gateonv1.DependencyHealth{
			Name: "Database", Healthy: true,
			LatencyMs: time.Since(dbStart).String(),
		})
	}
	return deps
}

func (s *ApiService) getRecentTLSErrors(epNames map[string]string) []*gateonv1.HandshakeError {
	recentErrors := telemetry.GlobalDiagnostics.GetRecentTLSErrors()
	diagErrors := make([]*gateonv1.HandshakeError, 0, len(recentErrors))
	for _, e := range recentErrors {
		name := epNames[e.EntryPointID]
		if name == "" {
			name = e.EntryPointID
		}
		diagErrors = append(diagErrors, &gateonv1.HandshakeError{
			Timestamp:      e.Timestamp.Format(time.RFC3339),
			RemoteAddr:     e.RemoteAddr,
			Error:          e.Error,
			EntrypointId:   e.EntryPointID,
			EntrypointName: name,
		})
	}
	return diagErrors
}

// Finding types the detectors emit in more than one place and that have a fix.
const (
	findingSecurityThreat = "security_threat"
	findingHighTraffic    = "high_traffic"
	findingBruteForce     = "brute_force_attempt"
	findingSecurityScan   = "security_scan"
)

// recommendationFix applies the recommendation of one type of finding.
type recommendationFix func(s *ApiService, ctx context.Context, req *gateonv1.ApplyRecommendationRequest) (*gateonv1.ApplyRecommendationResponse, error)

// recommendationFixes are the finding types ApplyRecommendation acts on. The
// dashboard offers "Apply automatic fix" for exactly these -- the list in
// ui/src/components/SecurityCenter/automaticFixes.ts, which a test holds to this
// one. It used to offer the button on every finding, and for nine types the
// click could only answer that the fix was not implemented.
var recommendationFixes = map[string]recommendationFix{
	"waf_block":           fixWAFFinding,
	"waf_blocked":         fixWAFFinding,
	"waf_violation":       fixWAFFinding,
	findingSecurityThreat: fixWAFFinding,
	"sqli_detected":       fixWAFFinding,
	"xss_detected":        fixWAFFinding,

	findingHighTraffic:              fixByBlockingSource,
	findingBruteForce:               fixByBlockingSource,
	findingSecurityScan:             fixByBlockingSource,
	"scanner":                       fixByBlockingSource,
	"slow_client_anomaly":           fixByBlockingSource,
	"security_block_recommendation": fixByBlockingSource,

	"management_access_violation": func(s *ApiService, ctx context.Context, _ *gateonv1.ApplyRecommendationRequest) (*gateonv1.ApplyRecommendationResponse, error) {
		return s.applyDisablePublicManagementRecommendation(ctx)
	},
	"shadowed_route": func(s *ApiService, ctx context.Context, req *gateonv1.ApplyRecommendationRequest) (*gateonv1.ApplyRecommendationResponse, error) {
		return s.applyFixShadowedRouteRecommendation(ctx, req.GetSource())
	},
	"unlisted_route": (*ApiService).applyCreateRouteRecommendation,
	"geofence_violation": func(s *ApiService, ctx context.Context, req *gateonv1.ApplyRecommendationRequest) (*gateonv1.ApplyRecommendationResponse, error) {
		return s.applyBlockCountryRecommendation(ctx, req.GetSource())
	},
	"security_vulnerability": func(s *ApiService, ctx context.Context, req *gateonv1.ApplyRecommendationRequest) (*gateonv1.ApplyRecommendationResponse, error) {
		return s.applyWafHardeningRecommendation(ctx, req.GetSource())
	},
	"cors_violation": func(s *ApiService, ctx context.Context, req *gateonv1.ApplyRecommendationRequest) (*gateonv1.ApplyRecommendationResponse, error) {
		if req.GetThreatId() == "" {
			return refuseFix("Threat ID is required for CORS resolution"), nil
		}
		return s.applyCORSRecommendation(ctx, req.GetThreatId())
	},
}

func fixWAFFinding(s *ApiService, ctx context.Context, req *gateonv1.ApplyRecommendationRequest) (*gateonv1.ApplyRecommendationResponse, error) {
	if req.GetThreatId() != "" {
		return s.applyWafExclusionRecommendation(ctx, req.GetThreatId())
	}
	return s.applyBlockIPRecommendation(ctx, req.GetSource())
}

// fixByBlockingSource blocks the source a finding names, and only that: one
// bounded entry on the block list (applyBlockIPRecommendation). It used to
// block the threat's fingerprint first, keyed to the source's /24 (/64), with
// no expiry and no exemption check -- every client of that browser build on
// that network, refused for good, while the answer spoke only of a 24-hour
// address block and, for an allowlisted source, reported failure (review-3 F2).
// A browser class on a network is not the source the finding names.
func fixByBlockingSource(s *ApiService, ctx context.Context, req *gateonv1.ApplyRecommendationRequest) (*gateonv1.ApplyRecommendationResponse, error) {
	return s.applyBlockIPRecommendation(ctx, req.GetSource())
}

func (s *ApiService) ApplyRecommendation(ctx context.Context, req *gateonv1.ApplyRecommendationRequest) (*gateonv1.ApplyRecommendationResponse, error) {
	if req == nil {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Request is required"}, nil
	}
	resp := refuseFix(fmt.Sprintf("Automatic resolution for '%s' is not implemented yet. Please follow the recommendation manually.", req.GetAnomalyType()))
	if fix, ok := recommendationFixes[req.GetAnomalyType()]; ok {
		var err error
		if resp, err = fix(s, ctx, req); err != nil {
			resp = refuseFix(err.Error())
		}
	}
	// What happened, not what was asked for: this entry used to read "Applied
	// resolution" before anything had run, including for fixes that did
	// nothing and for types that have none.
	s.logAudit(ctx, "apply_recommendation", "diagnostics", fmt.Sprintf("Recommendation for %s (%s): success=%t: %s",
		req.GetAnomalyType(), req.GetSource(), resp.GetSuccess(), resp.GetMessage()))
	return resp, nil
}

// recommendationBlockDuration is how long an "Apply fix" block holds: one of
// the manual-block durations the mitigation dashboard offers (ADR 0037). A
// recommendation is applied from a finding, not a decision about the address,
// so it lapses on its own; the operator extends it from Mitigations.
const recommendationBlockDuration = 24 * time.Hour

func (s *ApiService) applyBlockIPRecommendation(ctx context.Context, sourceIP string) (*gateonv1.ApplyRecommendationResponse, error) {
	if sourceIP == "" {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Source IP is required to block"}, nil
	}

	// Some detectors put a client fingerprint in Source rather than an address
	// -- detectImpossibleTravel emits "security_threat" keyed by fingerprint. An
	// ipfilter deny_list is parsed as addresses and CIDRs, so a fingerprint
	// written there matches nothing. It is blocked through the mechanism that
	// does enforce it, and only on a network (applyFingerprintBlock).
	if net.ParseIP(sourceIP) == nil {
		return applyFingerprintBlock(sourceIP), nil
	}

	// An address the request path never refuses is refused here before
	// anything is written. The block is keyed by repid.AddressKey -- the /64
	// for IPv6 (ADR 0058) -- and the exemption spares only the exact address,
	// so writing first blocked an allowlisted monitor's whole /64 while the fix
	// answered that the block was not enforced (review-3 F3). The predicate is
	// the one every listener asks.
	if identity.ExemptFromEnforcement(sourceIP) {
		return refuseFix(fmt.Sprintf("%s was not blocked, and nothing was written: %s.", sourceIP, exemptionReason(sourceIP))), nil
	}

	// One bounded entry on the block list every entrypoint and route enforces
	// (identity.AddressBlocked), which Remove Mitigation lifts and the
	// dashboard counts down. This used to add a block-ip-* ipfilter to every
	// route, one more per fix, with no expiry and outside that list, and to
	// announce an XDP shun that, with eBPF off, never happened (truth NEW-7).
	// The kernel entry, when eBPF is attached, is leased by the same write.
	if err := telemetry.MarkIPMitigatedFor(sourceIP, "Recommendation applied via API", recommendationBlockDuration); err != nil {
		return refuseFix(fmt.Sprintf("IP %s was not blocked: the mitigation could not be recorded (%v)", sourceIP, err)), nil
	}
	if !telemetry.IsIPMitigatedContext(ctx, sourceIP) {
		return refuseFix(fmt.Sprintf("IP %s was not blocked: the block is not in force.", sourceIP)), nil
	}
	//nolint:contextcheck // the same request-path predicate MitigateThreat asks; it takes no context.
	if res := exemptAddressAnswer(sourceIP); res != nil {
		return refuseFix(res.GetMessage()), nil
	}
	return &gateonv1.ApplyRecommendationResponse{
		Success: true,
		Message: fmt.Sprintf("IP %s is blocked on every entrypoint for %s%s. Extend or lift it under Mitigations.",
			sourceIP, recommendationBlockWords, s.kernelBlockWords()),
	}, nil
}

// recommendationBlockWords is recommendationBlockDuration as the message says it.
const recommendationBlockWords = "24 hours"

// kernelBlockWords says the kernel drops the address too, only when the XDP
// program is attached: the Holder answers a shun with nil when eBPF is off,
// which is how "shunned at XDP level" was reported with nothing in the kernel.
func (s *ApiService) kernelBlockWords() string {
	if s.EbpfManager == nil {
		return ""
	}
	if st, err := s.EbpfManager.GetMapStats(); err == nil && st.Attached {
		return ", and dropped in the kernel (eBPF) for the same time"
	}
	return ""
}

// applyFingerprintBlock blocks a fingerprint a finding names, on the network
// named with it. A fingerprint on its own is refused rather than blocked
// everywhere: it names a browser build shared by unrelated clients on every
// network, and a block on it was the widest false positive the gateway could
// produce (ADR 0026).
func applyFingerprintBlock(source string) *gateonv1.ApplyRecommendationResponse {
	key, ok := scopedFingerprintKey(source)
	if !ok {
		return refuseFix(fmt.Sprintf("%s is a client fingerprint, not an address, so it was not blocked. %s "+
			"Or block the addresses the finding names.", source, fingerprintScopeHelp))
	}
	telemetry.MarkUserMitigated(key, "JA4+", "Recommendation applied via API", "manual")
	if !telemetry.IsUserMitigated(key) {
		return refuseFix(fmt.Sprintf("The block on %s is not in force. A fingerprint released in the last "+
			"24 hours stays released until that hold expires.", key))
	}
	return &gateonv1.ApplyRecommendationResponse{
		Success: true,
		Message: fmt.Sprintf("Blocked %s: that client build, on that network only.", key),
	}
}

// fixNeedsPermission refuses a fix whose caller may not write what it
// changes. ApplyRecommendation itself needs only diagnostics:write, which a
// custom role can hold without the permission the resource's own API asks for;
// a fix is not a way around that API.
func fixNeedsPermission(what string) *gateonv1.ApplyRecommendationResponse {
	return refuseFix(fmt.Sprintf("This fix changes %s, which needs a permission your role does not have. "+
		"Nothing was changed.", what))
}

func (s *ApiService) applyCORSRecommendation(ctx context.Context, threatID string) (*gateonv1.ApplyRecommendationResponse, error) {
	if threatID == "" {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Threat ID is required"}, nil
	}
	if !callerMayWrite(ctx, auth.ResourceMiddlewares) {
		return fixNeedsPermission("the route's CORS middleware"), nil
	}

	threat, err := telemetry.GetSecurityThreatByID(ctx, threatID)
	if err != nil {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Failed to find threat: " + err.Error()}, nil
	}
	if threat.Type != "cors_violation" {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Threat is not a CORS violation"}, nil
	}
	origin, problem := corsThreatOrigin(threat.Details)
	if problem != "" {
		return refuseFix(problem), nil
	}
	rt, problem := s.threatRoute(ctx, threat.RouteID)
	if problem != "" {
		return refuseFix(problem), nil
	}
	corsMw := s.routeCORSMiddleware(ctx, rt)
	if corsMw == nil {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "No CORS middleware found for this route"}, nil
	}

	allowedOrigins := corsMw.GetConfig()["allowed_origins"]
	for o := range strings.SplitSeq(allowedOrigins, ",") {
		if strings.TrimSpace(o) == origin || o == "*" {
			return &gateonv1.ApplyRecommendationResponse{Success: true, Message: "Origin is already allowed or wildcard is used"}, nil
		}
	}
	if corsMw.Config == nil {
		corsMw.Config = make(map[string]string)
	}
	if allowedOrigins == "" {
		corsMw.Config["allowed_origins"] = origin
	} else {
		corsMw.Config["allowed_origins"] = strings.TrimSpace(allowedOrigins) + "," + origin
	}

	// Through the domain service, as an edit on the Middlewares page: the
	// factory proves the config builds, the binding guard runs (ADR 0072) and
	// every route using the middleware is rebuilt. Written to the store, none
	// of that ran.
	if err := s.middlewareService().SaveMiddleware(ctx, corsMw); err != nil {
		return refuseFix("Failed to update middleware: " + errorMessage(mapBindingRefusal(err))), nil
	}
	return &gateonv1.ApplyRecommendationResponse{
		Success: true,
		Message: fmt.Sprintf("Origin %s has been added to the allowed origins for route %s.", origin, rt.Id),
	}, nil
}

// corsThreatOrigin is the origin a cors_violation's Details name, or why there
// is none to allow. Details are built by reportCORSViolation from the raw
// Origin header -- the client's text, written into allowed_origins if taken as
// it is -- so it must be exactly one serialized origin: http or https, a host,
// an optional port, and nothing else. "*" allowed every site, a comma added a
// second origin the operator never saw, and "null" admits every sandboxed
// document.
func corsThreatOrigin(details string) (string, string) {
	const prefix = "Invalid CORS request from origin: "
	remaining, ok := strings.CutPrefix(details, prefix)
	if !ok {
		return "", "Invalid threat details format"
	}
	end := strings.Index(remaining, ". Allowed origins:")
	if end == -1 {
		return "", "Invalid threat details format (missing separator)"
	}
	origin := strings.TrimSpace(remaining[:end])
	if !isSingleOrigin(origin) {
		return "", "The finding's origin is not a single scheme://host[:port] origin, so it was not allowed. " +
			"Nothing was changed; add an origin by hand on the route's CORS middleware if one is wanted."
	}
	return origin, ""
}

// isSingleOrigin reports whether origin is one serialized web origin as a
// browser sends it: http or https, a host, an optional numeric port, and no
// user, path, query, fragment, wildcard, list separator or whitespace.
func isSingleOrigin(origin string) bool {
	if origin == "" || strings.ContainsAny(origin, ",* \t\r\n") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	if u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return false
	}
	if u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	return origin == u.Scheme+"://"+u.Host
}

// threatRoute is the route a finding names, by id or else by name, or why
// there is none.
func (s *ApiService) threatRoute(ctx context.Context, routeID string) (*gateonv1.Route, string) {
	if routeID == "" {
		return nil, "Route ID not found in threat"
	}
	if rt, ok := s.Routes.Get(ctx, routeID); ok {
		return rt, ""
	}
	for _, r := range s.Routes.List(ctx) {
		if r.Name == routeID {
			return r, ""
		}
	}
	return nil, "Route not found: " + routeID
}

// routeCORSMiddleware is a copy of the first cors middleware rt binds, or nil.
// A copy: the store hands out its live configuration, which the router reads
// while the fix edits it.
func (s *ApiService) routeCORSMiddleware(ctx context.Context, rt *gateonv1.Route) *gateonv1.Middleware {
	for _, mwID := range rt.Middlewares {
		mw, ok := s.Middlewares.Get(ctx, mwID)
		if !ok || mw.Type != "cors" {
			continue
		}
		if clone, ok := proto.Clone(mw).(*gateonv1.Middleware); ok {
			return clone
		}
	}
	return nil
}

func (s *ApiService) applyDisablePublicManagementRecommendation(ctx context.Context) (*gateonv1.ApplyRecommendationResponse, error) {
	if s.Globals == nil {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Global config store not available"}, nil
	}
	if !s.Globals.Get(ctx).GetManagement().GetAllowPublicManagement() {
		return &gateonv1.ApplyRecommendationResponse{Success: true, Message: "Public management access is already disabled."}, nil
	}

	// Management exposure is administrator-only (ADR 0040), narrowing it
	// included: an administrator may be reaching the dashboard through the
	// public entrypoint this switches off.
	err := s.editGlobal(ctx, func(cfg *gateonv1.GlobalConfig) {
		if cfg.Management == nil {
			cfg.Management = &gateonv1.ManagementConfig{}
		}
		cfg.Management.AllowPublicManagement = false
	})
	if err != nil {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Failed to update global config: " + errorMessage(err)}, nil
	}

	if s.Invalidator != nil {
		s.Invalidator.InvalidateRoutes(func(*gateonv1.Route) bool { return true })
	}

	return &gateonv1.ApplyRecommendationResponse{
		Success: true,
		Message: "Public management access disabled for security.",
	}, nil
}

func (s *ApiService) applyFixShadowedRouteRecommendation(ctx context.Context, routeID string) (*gateonv1.ApplyRecommendationResponse, error) {
	if routeID == "" {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Route ID is required to fix shadowing"}, nil
	}
	if !callerMayWrite(ctx, auth.ResourceRoutes) {
		return fixNeedsPermission("a route's priority"), nil
	}
	stored, ok := s.Routes.Get(ctx, routeID)
	if !ok {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Route not found"}, nil
	}
	// A copy, saved through the domain service as a Routes-page edit is: the
	// rule and stream mode are validated and the binding guards run (ADR 0038,
	// 0046, 0072). The live route used to be raised in place and written to the
	// store, so the router saw the change before the save and no check ran.
	rt, ok := proto.Clone(stored).(*gateonv1.Route)
	if !ok {
		return refuseFix("Route could not be copied; nothing was changed."), nil
	}
	rt.Priority += 100
	if err := s.routeService().SaveRoute(ctx, rt); err != nil {
		return refuseFix("Failed to update route priority: " + errorMessage(mapBindingRefusal(err))), nil
	}
	// Priority orders every route against every other, so all are rebuilt.
	s.invalidator().InvalidateRoutes(func(*gateonv1.Route) bool { return true })
	return &gateonv1.ApplyRecommendationResponse{
		Success: true,
		Message: fmt.Sprintf("Priority for route '%s' increased to %d.", rt.Name, rt.Priority),
	}, nil
}

func (s *ApiService) MitigateThreat(ctx context.Context, req *gateonv1.MitigateThreatRequest) (*gateonv1.MitigateThreatResponse, error) {
	source := req.GetSource()
	if source == "" {
		return &gateonv1.MitigateThreatResponse{Success: false, Message: "Source is required"}, nil
	}

	typ := req.GetType()
	reason := req.GetReason()
	if reason == "" {
		reason = "Manually mitigated by administrator"
	}
	category := req.GetCategory()
	if category == "" {
		category = "manual"
	}

	isIP := net.ParseIP(source) != nil

	// Both Mark* calls swallow a missing store and log-and-continue on a failed
	// write, and a fingerprint released in the last 24h stays released through
	// its hold, so "we called it" is not "it is blocked". Ask the same predicate
	// the request path asks before telling an operator the source is contained.
	var mitigated bool
	if isIP {
		// Error deliberately not returned here: the read-back on the next line
		// is the stronger check, because it asks the same predicate the request
		// path asks rather than trusting the writer's own account.
		//
		// A positive duration bounds the block so it lapses on its own (ADR
		// 0037); zero or absent holds it until released, as before. Only an IP
		// block carries this -- a fingerprint block has its own TTL.
		if d := req.GetDurationSeconds(); d > 0 {
			_ = telemetry.MarkIPMitigatedFor(source, reason, time.Duration(d)*time.Second)
		} else {
			_ = telemetry.MarkIPMitigated(source, reason)
		}
		mitigated = telemetry.IsIPMitigated(source)
	} else {
		// A fingerprint is blocked on a network, never everywhere (ADR 0026).
		key, ok := scopedFingerprintKey(source)
		if !ok {
			return &gateonv1.MitigateThreatResponse{Success: false, Message: fmt.Sprintf(
				"%s was not blocked: it is not an address. %s", source, fingerprintScopeHelp)}, nil
		}
		telemetry.MarkUserMitigated(key, cmp.Or(typ, "JA4+"), reason, category)
		source = key
		mitigated = telemetry.IsUserMitigated(key)
	}

	if !mitigated {
		return &gateonv1.MitigateThreatResponse{
			Success: false,
			Message: fmt.Sprintf("Mitigation for %s is not in force, so the source is "+
				"not blocked. A fingerprint released in the last 24 hours stays "+
				"released until that hold expires.", source),
		}, nil
	}
	if isIP {
		if res := exemptAddressAnswer(source); res != nil {
			return res, nil
		}
	}

	return &gateonv1.MitigateThreatResponse{
		Success: true,
		Message: fmt.Sprintf("Source %s successfully mitigated.%s", source, ipReach(isIP, source)),
	}, nil
}

func ipReach(isIP bool, source string) string {
	if !isIP {
		return ""
	}
	return blockReach(source)
}

// exemptAddressAnswer is the answer for an address the block list now names
// but the request path will never refuse: loopback, or one in
// GATEON_MITIGATION_ALLOWLIST. It asks identity.AddressBlocked, the predicate
// every listener asks; the read-back above asks only whether the address is
// listed, which is how 127.0.0.1 was reported "successfully mitigated" while
// every request from it was served. Nil when the block is enforced.
func exemptAddressAnswer(ip string) *gateonv1.MitigateThreatResponse {
	if identity.AddressBlocked(ip) {
		return nil
	}
	return &gateonv1.MitigateThreatResponse{
		Success: false,
		Message: fmt.Sprintf("%s was recorded on the block list but is not enforced: %s. "+
			"Requests from it are still served.%s", ip, exemptionReason(ip), blockReach(ip)),
	}
}

// blockReach names what an address block covers beyond the address, for an
// answer to say: an IPv6 block is its /64 (ADR 0058), so blocking one
// allowlisted address of a /64 refuses every other address in it, and an
// answer that named only the address hid that. Empty for IPv4.
func blockReach(ip string) string {
	key := repid.AddressKey(ip)
	if !strings.Contains(key, ":") {
		return ""
	}
	return fmt.Sprintf(" The block covers %s/64: every other address in it is refused.", key)
}

// exemptionReason says why the request path never refuses ip, an address
// identity.ExemptFromEnforcement exempts.
func exemptionReason(ip string) string {
	if httputil.IsLoopback(ip) {
		return "it is a loopback address, which is never refused (the gateway's own traffic, " +
			"and every client behind a local proxy that sets no forwarding header)"
	}
	return "it is in GATEON_MITIGATION_ALLOWLIST, whose addresses are never refused"
}

func (s *ApiService) RemoveMitigatedThreat(ctx context.Context, req *gateonv1.RemoveMitigatedThreatRequest) (*gateonv1.RemoveMitigatedThreatResponse, error) {
	if req.Source == "" {
		return &gateonv1.RemoveMitigatedThreatResponse{Success: false, Message: "Source identification is required"}, nil
	}

	// Ensure all background threats are processed before we try to unmitigate.
	// This prevents race conditions where a queued threat re-mitigates the user.
	telemetry.FlushThreats()

	source := req.Source
	isIP := net.ParseIP(source) != nil

	// 1. Remove from eBPF shunning if it's an IP and eBPF is enabled
	if isIP && s.EbpfManager != nil {
		if err := s.EbpfManager.UnshunIP(source); err != nil {
			logger.L.LogWarn("Failed to unshun IP at XDP level (might not be shunned)", "error", err, "ip", source)
		} else {
			logger.L.LogInfo("IP unshunned at XDP level", "ip", source)
		}
		// And its kernel rate limit. Automatic mitigation throttles as well as
		// shuns, and the release lifted only the shun: the operator was told
		// the address was released while it stayed held to 100 packets a second.
		if err := s.EbpfManager.ClearAdaptiveRateLimit(source); err != nil {
			logger.L.LogWarn("Failed to lift the kernel rate limit (might not be limited)", "error", err, "ip", source)
		}
	}
	// And the history that earned the limit, or the next analysis pass would
	// find the same address and set it again.
	if isIP && s.Throttles != nil {
		s.Throttles.Forget(source)
	}

	if isIP {
		mwID := "block-ip-" + strings.ReplaceAll(source, ".", "-")
		mwID = strings.ReplaceAll(mwID, ":", "-")

		// 2. Remove middleware from all routes
		routes := s.Routes.List(ctx)
		for _, rt := range routes {
			oldLen := len(rt.Middlewares)
			rt.Middlewares = slices.DeleteFunc(rt.Middlewares, func(m string) bool {
				return m == mwID
			})
			if len(rt.Middlewares) != oldLen {
				if err := s.Routes.Update(ctx, rt); err != nil {
					logger.L.LogError("Failed to update route while removing mitigation", "error", err, "route", rt.Id)
				}
			}
		}

		// 3. Delete the middleware itself
		if err := s.Middlewares.Delete(ctx, mwID); err != nil {
			logger.L.LogWarn("Failed to delete mitigation middleware (might not exist)", "error", err, "mwID", mwID)
		}
	}

	if s.Invalidator != nil {
		s.Invalidator.InvalidateRoutes(func(*gateonv1.Route) bool { return true })
	}

	// 4. Mark as unmitigated in telemetry and reset reputation
	if isIP {
		if err := telemetry.MarkIPUnmitigated(source); err != nil {
			return &gateonv1.RemoveMitigatedThreatResponse{
				Success: false,
				Message: fmt.Sprintf("%s was not released: the release could not be recorded (%v). "+
					"The source is still blocked.", source, err),
			}, nil
		}
		s.resetReputationForIP(ctx, source)
		// The honeypot keeps a ban of its own, in memory, in front of every
		// route; nothing above reaches it.
		security.ReleaseHoneypotBan(source)
	} else if !releaseFingerprintMitigation(source, req.GetJa4Plus(), req.GetJa4H()) {
		return &gateonv1.RemoveMitigatedThreatResponse{
			Success: false,
			Message: fmt.Sprintf("No active mitigation found for %s, so nothing was released. "+
				"Reputation was reset; if the source is still blocked, release it from the "+
				"mitigation list, which carries the exact fingerprint.", source),
		}, nil
	}

	return &gateonv1.RemoveMitigatedThreatResponse{
		Success: true,
		Message: fmt.Sprintf("Mitigation for %s removed successfully.", source),
	}, nil
}

// releaseFingerprintMitigation releases a non-IP source and reports whether an
// in-force mitigation was actually removed.
//
// A fingerprint block is a client class on one network (repid.For, ADR 0026).
// A row from the mitigation list names one exactly, and that one is released.
// Anything else names a class -- a threat's whole JA4+, or a client too old to
// send ja4plus sending the JA4 and JA4H apart -- and the class is released on
// every network it is blocked on, and held there, as a fingerprint release did
// when a block was the class everywhere.
func releaseFingerprintMitigation(source, ja4plus, ja4h string) bool {
	// Reputation is reset either way: it is a separate decay, not the block, and
	// an operator who asked for a release should get it even when the block they
	// were looking at has already expired. For a class, every network's score,
	// because that is where the scores are; for a key from the list, that
	// network's, which is the key itself.
	telemetry.ResetReputationClass(source)

	key := cmp.Or(ja4plus, source)
	if repid.Scoped(key) {
		return telemetry.MarkUserUnmitigated(key)
	}
	if ja4plus == "" && ja4h != "" {
		key = source + "_" + ja4h
	}
	return telemetry.ReleaseUserMitigationClass(key)
}

// scopedFingerprintKey turns what an operator names -- "fingerprint|address",
// or a key as the mitigation list shows one, "fingerprint|network" -- into the
// key UserMitigation enforces: the fingerprint's class on that address's /24 or
// /64. A fingerprint on its own names a client build on every network and is
// refused (ADR 0026).
func scopedFingerprintKey(source string) (string, bool) {
	i := strings.LastIndex(source, "|")
	if i <= 0 {
		return "", false
	}
	addr, ok := networkAddress(source[i+1:])
	if !ok {
		return "", false
	}
	return repid.For(source[:i], addr), true
}

// networkAddress is an address on the network where names: an address, the
// first address of a prefix, or the first of a /24 written as the mitigation
// list writes one ("203.0.113").
func networkAddress(where string) (string, bool) {
	if a, err := netip.ParseAddr(where); err == nil {
		return a.String(), true
	}
	if p, err := netip.ParsePrefix(where); err == nil {
		return p.Addr().String(), true
	}
	if a, err := netip.ParseAddr(where + ".0"); err == nil && a.Is4() {
		return a.String(), true
	}
	return "", false
}

// fingerprintScopeHelp is what an operator is told when a fingerprint names no
// network.
const fingerprintScopeHelp = "A fingerprint names a client build, which every user of that build shares " +
	"on every network, so it is blocked one network at a time: name an address on the network after " +
	"it, as <fingerprint>|203.0.113.7, to block it on 203.0.113.0/24."

func (s *ApiService) threatToAnomaly(ctx context.Context, t *telemetry.SecurityThreat) *gateonv1.Anomaly {
	a := ThreatToAnomaly(t)
	if a.CountryCode == "" || (a.Latitude == 0 && a.Longitude == 0) {
		populateAnomalyGeo(ctx, a, t.SourceIP)
	}
	return a
}

// threatSeverity grades a threat on the dashboard's critical/high/medium/low
// scale: the recorded severity lowercased, or one derived from the score when
// nothing was recorded.
func threatSeverity(t *telemetry.SecurityThreat) string {
	if severity := strings.ToLower(t.Severity); severity != "" {
		return severity
	}
	switch {
	case t.Score >= 100:
		return "critical"
	case t.Score >= 60:
		return "high"
	case t.Score >= 30:
		return severityMedium
	}
	return "low"
}

// ThreatToAnomaly is the shape a recorded threat has everywhere the dashboard
// sees one: the threat list, the threat detail and the live /v1/watch stream,
// which the dashboard merges into that list. It does no geo lookup; the list
// fills gaps in on its own, and a live threat was enriched before it was
// broadcast.
func ThreatToAnomaly(t *telemetry.SecurityThreat) *gateonv1.Anomaly {
	return &gateonv1.Anomaly{
		Type:            t.Type,
		Severity:        threatSeverity(t),
		Description:     t.Details,
		Recommendation:  t.Recommendation,
		Timestamp:       t.Time.Format(time.RFC3339),
		Source:          t.SourceIP,
		Score:           t.Score,
		Confidence:      t.Confidence,
		Entropy:         t.Entropy,
		ClusterSize:     int32(t.ClusterSize),
		Ja4:             t.JA4,
		Ja4H:            t.JA4H,
		Ja4Plus:         t.Fingerprint,
		RouteId:         t.RouteID,
		RequestUri:      t.RequestURI,
		Category:        t.Category,
		ActionTaken:     t.ActionTaken,
		Mitigated:       t.Mitigated,
		RequestHeaders:  t.RequestHeaders,
		RequestBody:     t.RequestBody,
		ResponseHeaders: t.ResponseHeaders,
		ResponseBody:    t.ResponseBody,
		UserAgent:       t.UserAgent,
		HttpMethod:      t.Method,
		TriggeredRules:  t.TriggeredRules,
		Reputation:      t.Reputation,
		Id:              t.ID,
		CountryCode:     t.CountryCode,
		Latitude:        t.Latitude,
		Longitude:       t.Longitude,
		SourceIps:       t.SourceIPs,
		Occurrences:     threatOccurrences(t.Hits),
	}
}

// threatOccurrences is how many requests a stored threat stands for, as the
// dashboard reads it: a row's hits, which folded repeats raise (ADR 0114). A
// threat not read back from the store carries none, and says so with 0.
func threatOccurrences(hits int64) int32 {
	return int32(min(max(hits, 0), math.MaxInt32))
}

func (s *ApiService) resetReputationForIP(ctx context.Context, ip string) {
	// 1. Reset reputation for the IP itself: the identity a threat carrying no
	// fingerprint is scored under.
	telemetry.ResetReputation(repid.For("", ip))

	// 2. Find and reset reputation for all associated fingerprints (JA4, etc.)
	//
	// Under the key the reputation blocker reads: the fingerprint scoped to this
	// address's network, never the bare fingerprint (ADR 0011). Resetting the
	// bare one cleared a key the recording path stopped writing when scores were
	// scoped, so a release answered "removed successfully" while the client kept
	// its score of zero and its 403 on every route.
	fps := telemetry.GetAssociatedFingerprints(ctx, ip)
	for _, fp := range fps {
		telemetry.ResetReputation(repid.For(fp, ip))
		// And the fingerprint block, which is the class on this address's
		// network (ADR 0026): the one this address's clients were refused by.
		telemetry.MarkUserUnmitigated(repid.For(fp, ip))
	}
}

func (s *ApiService) ListSecurityThreats(ctx context.Context, req *gateonv1.ListSecurityThreatsRequest) (*gateonv1.ListSecurityThreatsResponse, error) {
	limit := int(req.GetLimit())
	if limit <= 0 {
		limit = 50
	}
	offset := int(req.GetOffset())

	if kind, isMitigationList := mitigationLists[req.GetStatus()]; isMitigationList {
		return s.listMitigations(ctx, kind, limit, offset), nil
	}

	filter := &telemetry.ThreatFilter{
		Search:   req.GetSearch(),
		Category: req.GetCategory(),
		Status:   req.GetStatus(),
	}

	// Use Lite variant to avoid fetching massive request/response body blobs
	// for the list view, which is what typically causes timeouts in the UI.
	threats := telemetry.GetSecurityThreatsLite(ctx, limit, offset, filter)
	total := telemetry.CountSecurityThreats(ctx, filter)
	res := make([]*gateonv1.Anomaly, len(threats))

	// Parallelize GeoIP enrichment and conversion. Since ResolveIPInfo involves
	// potential HTTP lookups (with 1s rate limit) or DB scans, serial processing
	// of 50-100 threats can easily blow the UI timeout.
	g, gctx := errgroup.WithContext(ctx)
	for i, t := range threats {
		i, t := i, t // closure capture
		g.Go(func() error {
			res[i] = s.threatToAnomaly(gctx, t)
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	return &gateonv1.ListSecurityThreatsResponse{
		Threats:    res,
		TotalCount: int32(total),
	}, nil
}

// mitigationList is which mitigations a ListSecurityThreats status asks for.
type mitigationList int

const (
	mitigationsAll mitigationList = iota
	mitigationsUser
	mitigationsIP
)

// mitigationLists maps the statuses that ask for mitigations, in both the
// spellings clients send, to what they list.
var mitigationLists = map[string]mitigationList{
	"mitigated":      mitigationsAll,
	"user_mitigated": mitigationsUser, "userMitigated": mitigationsUser,
	"ip_mitigated": mitigationsIP, "ipMitigated": mitigationsIP,
}

// listMitigations pages through what is blocking or limiting sources now. The
// address and combined lists start with the kernel's adaptive rate limits
// (kernelThrottles), then carry on into the stored mitigations; the count is
// both together.
func (s *ApiService) listMitigations(ctx context.Context, kind mitigationList, limit, offset int) *gateonv1.ListSecurityThreatsResponse {
	var throttles []ebpf.AdaptiveLimit
	if kind != mitigationsUser {
		throttles = s.kernelThrottles()
	}
	// Both come from the request: nothing is sized by limit, and a negative
	// offset is the first page rather than an index below zero.
	offset = max(0, offset)
	var res []*gateonv1.Anomaly
	if offset < len(throttles) {
		for _, l := range throttles[offset:min(len(throttles), offset+limit)] {
			res = append(res, throttleAnomaly(l))
		}
	}
	stored, storedTotal := storedMitigations(ctx, kind, limit-len(res), max(0, offset-len(throttles)))
	for _, m := range stored {
		res = append(res, storedMitigationAnomaly(ctx, m))
	}
	return &gateonv1.ListSecurityThreatsResponse{Threats: res, TotalCount: int32(len(throttles) + storedTotal)}
}

// storedMitigations is a page of the mitigations the telemetry store holds, and
// how many there are. A page of none still counts them: the stores read a
// limit of 0 as their default page.
func storedMitigations(ctx context.Context, kind mitigationList, limit, offset int) ([]telemetry.CombinedMitigation, int) {
	fetch := max(limit, 1)
	var page []telemetry.CombinedMitigation
	var total int
	switch kind {
	case mitigationsUser:
		var rows []telemetry.UserMitigation
		rows, total = telemetry.GetUserMitigations(ctx, fetch, offset)
		for _, m := range rows {
			page = append(page, telemetry.CombinedMitigation{
				SourceType: "user", Source: m.Fingerprint, JA4H: m.JA4H, Type: m.Type, Category: m.Category,
				Status: m.Status, Reason: m.Reason, MitigatedAt: m.MitigatedAt, UnmitigatedAt: m.UnmitigatedAt, UpdatedAt: m.UpdatedAt,
			})
		}
	case mitigationsIP:
		var rows []telemetry.IPMitigation
		rows, total = telemetry.GetIPMitigations(ctx, fetch, offset)
		for _, m := range rows {
			page = append(page, telemetry.CombinedMitigation{
				SourceType: "ip", Source: m.IP, Type: "ip_shunning", Category: "threat_intel",
				Status: m.Status, Reason: m.Reason, MitigatedAt: m.MitigatedAt, UnmitigatedAt: m.UnmitigatedAt, UpdatedAt: m.UpdatedAt,
				ExpiresAt: m.ExpiresAt,
			})
		}
	default:
		page, total = telemetry.GetCombinedMitigations(ctx, fetch, offset)
	}
	if limit <= 0 {
		return nil, total
	}
	return page, total
}

// storedMitigationAnomaly is how a stored mitigation is listed.
func storedMitigationAnomaly(ctx context.Context, m telemetry.CombinedMitigation) *gateonv1.Anomaly {
	a := &gateonv1.Anomaly{
		Source:         m.Source,
		Type:           m.Type,
		Mitigated:      true,
		Timestamp:      m.MitigatedAt.Format(time.RFC3339),
		Description:    m.Reason,
		Category:       m.Category,
		Severity:       severityHigh,
		ActionTaken:    telemetry.ActionBlocked,
		Recommendation: "Clients of this build on this network are refused: the fingerprint's class and the network it attacked from.",
		// The class, and the whole key: Allow on the row releases exactly this
		// block, the class on this one network.
		Ja4:     repid.ClassOf(m.Source),
		Ja4H:    m.JA4H,
		Ja4Plus: m.Source,
	}
	if m.SourceType == "ip" {
		a.Recommendation = "IP address is mitigated/shunned at the network layer."
		a.Ja4 = ""
		a.Ja4Plus = ""
		// An automatic shun lapses (ADR 0031): the row counts down to it, as a
		// kernel throttle's does. An operator's block has no end to show.
		if m.ExpiresAt != nil {
			a.ExpiresAt = rfc3339OrEmpty(*m.ExpiresAt)
			a.Recommendation = "Shunned automatically; it lifts on its own at the time shown, and a shun " +
				"earned again soon after lasts twice as long, up to a day. Allow lifts it now and keeps " +
				"automatic shuns off the address for a day."
		}
	}
	populateAnomalyGeo(ctx, a, m.Source)
	return a
}

// adaptiveLimitLister is the eBPF holder's view of the kernel's adaptive rate
// limits (ebpf.Holder.AdaptiveLimits).
type adaptiveLimitLister interface {
	AdaptiveLimits() []ebpf.AdaptiveLimit
	AdaptiveLimitCount() int
}

// kernelThrottles is every adaptive rate limit in the kernel. Five components
// set them -- the WAF, the HTTP rate limiter, anomaly detection and the RL
// limiter the AI findings feed -- and none was listed anywhere, so an address
// could be held to a few packets a second with nothing on the mitigation page
// to show it or to release it from.
func (s *ApiService) kernelThrottles() []ebpf.AdaptiveLimit {
	if l, ok := s.EbpfManager.(adaptiveLimitLister); ok {
		return l.AdaptiveLimits()
	}
	return nil
}

// kernelThrottleCount is how many adaptive rate limits are in the kernel.
func (s *ApiService) kernelThrottleCount() int {
	if l, ok := s.EbpfManager.(adaptiveLimitLister); ok {
		return l.AdaptiveLimitCount()
	}
	return 0
}

// kernelThrottleType is how an adaptive rate limit is listed among mitigations.
const kernelThrottleType = "kernel_throttle"

// throttleAnomaly is how an adaptive rate limit is listed: its address (for
// IPv6, its /64), its rate, why it was set, and when it lapses. Releasing it is
// the ordinary release of its Source.
func throttleAnomaly(l ebpf.AdaptiveLimit) *gateonv1.Anomaly {
	reason := l.Reason
	if reason == "" {
		reason = "not recorded by what set it"
	}
	who := l.Key
	if ip := net.ParseIP(l.Key); ip != nil && ip.To4() == nil {
		who += "/64"
	}
	return &gateonv1.Anomaly{
		Id:          kernelThrottleType + ":" + l.Key,
		Type:        kernelThrottleType,
		Source:      l.Key,
		Mitigated:   true,
		ActionTaken: telemetry.ActionThrottled,
		Category:    "kernel_rate_limit",
		Severity:    severityMedium,
		Timestamp:   l.SetAt.UTC().Format(time.RFC3339),
		// The lease's end as a field of its own, so the dashboard can count
		// down to it; it used to exist only inside the description's prose.
		ExpiresAt: rfc3339OrEmpty(l.Expires),
		Description: fmt.Sprintf("%s is rate-limited in the kernel to %s, after a burst of 64. Why: %s. "+
			"Lapses at %s unless set again.", who, packetRate(l.Interval), reason, l.Expires.UTC().Format(time.RFC3339)),
		Recommendation: "Allow lifts the limit now and resets the automatic history behind it. Left alone, it " +
			"lapses on its own once nothing sets it again.",
	}
}

// rfc3339OrEmpty formats t as RFC 3339 in UTC, or "" for the zero time, which
// would otherwise read as a moment two thousand years ago.
func rfc3339OrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// packetRate says how many packets a second an interval allows.
func packetRate(interval time.Duration) string {
	if interval <= 0 {
		return "no limit"
	}
	if interval >= time.Second {
		return fmt.Sprintf("one packet every %s", interval)
	}
	return fmt.Sprintf("%d packets a second", time.Second/interval)
}

func (s *ApiService) GetSecurityThreat(ctx context.Context, req *gateonv1.GetSecurityThreatRequest) (*gateonv1.GetSecurityThreatResponse, error) {
	th, err := telemetry.GetSecurityThreatByID(ctx, req.GetId())
	if err != nil {
		return nil, err
	}
	return &gateonv1.GetSecurityThreatResponse{
		Threat: s.threatToAnomaly(ctx, th),
	}, nil
}

func (s *ApiService) ListReputations(ctx context.Context, req *gateonv1.ListReputationsRequest) (*gateonv1.ListReputationsResponse, error) {
	limit := int(req.GetLimit())
	if limit <= 0 {
		limit = 50
	}
	reps := telemetry.GetWorstReputations(limit)
	res := make([]*gateonv1.Reputation, 0, len(reps))

	for _, r := range reps {
		res = append(res, &gateonv1.Reputation{
			Fingerprint:    r.Fingerprint,
			Score:          r.Score,
			LastEvent:      r.LastEvent.Format(time.RFC3339),
			ViolationCount: int32(r.ViolationCount),
			History:        r.History,
		})
	}
	return &gateonv1.ListReputationsResponse{Reputations: res}, nil
}

func (s *ApiService) applyBlockCountryRecommendation(ctx context.Context, countryCode string) (*gateonv1.ApplyRecommendationResponse, error) {
	if countryCode == "" {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Country code is required"}, nil
	}

	if s.Globals == nil {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Global config service not available"}, nil
	}

	if slices.Contains(s.Globals.Get(ctx).GetGeoip().GetBlockedCountries(), countryCode) {
		return &gateonv1.ApplyRecommendationResponse{Success: true, Message: fmt.Sprintf("Country %s is already blocked.", countryCode)}, nil
	}
	err := s.editGlobal(ctx, func(globalCfg *gateonv1.GlobalConfig) {
		if globalCfg.Geoip == nil {
			globalCfg.Geoip = &gateonv1.GeoIPConfig{}
		}
		globalCfg.Geoip.BlockedCountries = append(globalCfg.Geoip.BlockedCountries, countryCode)
	})
	if err != nil {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Failed to update config: " + errorMessage(err)}, nil
	}

	return &gateonv1.ApplyRecommendationResponse{
		Success: true,
		Message: fmt.Sprintf("Country %s has been added to the blocklist.", countryCode),
	}, nil
}

func (s *ApiService) applyWafExclusionRecommendation(ctx context.Context, threatID string) (*gateonv1.ApplyRecommendationResponse, error) {
	// An exception is a WAF rule change, which the WAF rules API guards.
	if !callerMayWrite(ctx, auth.ResourceWafRules) {
		return fixNeedsPermission("the WAF's rule exceptions"), nil
	}
	threat, err := telemetry.GetSecurityThreatByID(ctx, threatID)
	if err != nil {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Threat not found: " + err.Error()}, nil
	}

	if s.Globals == nil {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Global config service not available"}, nil
	}

	ruleIDs := make([]string, 0)
	if threat.TriggeredRules != "" {
		var ids []int
		if err := json.Unmarshal([]byte(threat.TriggeredRules), &ids); err == nil {
			for _, id := range ids {
				ruleIDs = append(ruleIDs, strconv.Itoa(id))
			}
		}
	}

	if len(ruleIDs) == 0 {
		// Fallback to parsing from details (for legacy logs)
		ruleID := ""
		if strings.Contains(threat.Details, "Rule ") {
			parts := strings.Split(threat.Details, "Rule ")
			if len(parts) > 1 {
				ruleID = strings.Split(parts[1], ")")[0]
				ruleID = strings.Split(ruleID, ":")[0]
			}
		}
		if ruleID == "" && strings.Contains(threat.Details, "[id \"") {
			parts := strings.Split(threat.Details, "[id \"")
			if len(parts) > 1 {
				ruleID = strings.Split(parts[1], "\"")[0]
			}
		}
		if ruleID != "" {
			ruleIDs = append(ruleIDs, ruleID)
		}
	}

	if len(ruleIDs) == 0 {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Could not identify the specific WAF rule to exclude from threat details."}, nil
	}

	globalCfg := s.Globals.Get(ctx)
	if globalCfg.Waf == nil {
		globalCfg.Waf = &gateonv1.WafConfig{Enabled: true}
	}

	uri := threat.RequestURI
	if uri == "" {
		uri = "/"
	}

	// Suppression is an exception, not a generated rule.
	//
	// The previous implementation wrote a SecLang rule containing
	// ctl:ruleRemoveById, which meant the suppression appeared in the rule list
	// as if it were a detection and its scope was whatever the generated
	// directive happened to say. An exception names the rule it suppresses, is
	// always scoped, and records why.
	idsStr := strings.Join(ruleIDs, ", ")
	if s.WafExceptions == nil {
		return &gateonv1.ApplyRecommendationResponse{
			Success: false,
			Message: "Exception store is not available.",
		}, nil
	}

	// An exception is scoped by path, so the query string has to go: the
	// recorded threat carries a full request URI, and "/search?q=<script>" as a
	// path prefix matches nothing at all — the exception would be stored, the
	// dashboard would report success, and the request would keep being blocked.
	scope := uri
	if i := strings.IndexByte(scope, '?'); i >= 0 {
		scope = scope[:i]
	}
	if scope == "" {
		scope = "/"
	}
	// The exact path, not a prefix.
	//
	// An exception is a hole in the firewall, so it gets the narrowest scope
	// that fixes the reported false positive. Widening it to a subtree would
	// suppress the rule for endpoints nobody has looked at, and the operator
	// who clicked one button on one request would have no reason to expect it.
	// A trailing "/*" would also be wrong rather than merely broad: it matches
	// the subtree *below* the path and not the path itself, so the very request
	// that was reported would still be blocked.

	for _, id := range ruleIDs {
		ruleID, convErr := strconv.ParseUint(id, 10, 32)
		if convErr != nil {
			continue
		}
		exErr := s.WafExceptions.Add(ctx, &waf.Exception{
			ID:      fmt.Sprintf("fp-%d-%d", ruleID, time.Now().UnixNano()),
			RuleID:  uint32(ruleID),
			Path:    scope,
			Note:    fmt.Sprintf("Marked as a false positive from the security dashboard for %s", uri),
			Enabled: true,
		})
		if exErr != nil {
			return &gateonv1.ApplyRecommendationResponse{
				Success: false,
				Message: fmt.Sprintf("Failed to save the exception: %v", exErr),
			}, nil
		}
	}

	// Reset reputation (including all associated fingerprints) and mark as unmitigated
	s.resetReputationForIP(ctx, threat.SourceIP)
	if err := telemetry.MarkIPUnmitigated(threat.SourceIP); err != nil {
		return &gateonv1.ApplyRecommendationResponse{
			Success: false,
			Message: fmt.Sprintf("Rules [%s] are now excepted for '%s', but %s was not released: "+
				"the release could not be recorded (%v).", idsStr, scope, threat.SourceIP, err),
		}, nil
	}

	return &gateonv1.ApplyRecommendationResponse{
		Success: true,
		Message: fmt.Sprintf("Rules [%s] are now excepted for '%s'. IP reputation reset.", idsStr, scope),
	}, nil
}

func (s *ApiService) applyWafHardeningRecommendation(ctx context.Context, reason string) (*gateonv1.ApplyRecommendationResponse, error) {
	if s.Globals == nil {
		return &gateonv1.ApplyRecommendationResponse{Success: false, Message: "Global config service not available"}, nil
	}

	// What the fix can change is whether the gateway-wide WAF runs and whether
	// it blocks. It used to set the global category booleans, which the global
	// WAF ignores -- it runs every category (ADR 0044) -- and to report "core
	// protections and OWASP CRS" enabled while an audit-only WAF stayed
	// audit-only and blocked nothing (truth NEW-7).
	var changed []string
	err := s.editGlobal(ctx, func(globalCfg *gateonv1.GlobalConfig) {
		changed = changed[:0]
		if globalCfg.Waf == nil {
			globalCfg.Waf = &gateonv1.WafConfig{}
		}
		if !globalCfg.Waf.Enabled {
			globalCfg.Waf.Enabled = true
			changed = append(changed, "turned the gateway-wide WAF on")
		}
		if globalCfg.Waf.AuditOnly {
			globalCfg.Waf.AuditOnly = false
			changed = append(changed, "turned audit-only off, so it now refuses what it matches")
		}
	})
	if err != nil {
		return refuseFix("Failed to update config: " + errorMessage(err)), nil
	}
	if len(changed) > 0 {
		s.rebuildForGlobalWAF()
	}
	return &gateonv1.ApplyRecommendationResponse{Success: true, Message: hardeningMessage(changed)}, nil
}

// rebuildForGlobalWAF makes a changed global WAF reach the requests it
// describes. The router builds the global WAF into each route's chain when the
// chain is built, and caches the chain, so a saved change does nothing until
// the chain is rebuilt: the hardening fix used to report "audit-only off, so it
// now refuses what it matches" while every cached route kept the audit-only
// WAF and forwarded every attack. It drops what UpdateGlobalConfig drops after
// a WAF change -- the built WAFs, then every route's chain.
func (s *ApiService) rebuildForGlobalWAF() {
	wafmw.InvalidateWAFCache()
	s.invalidator().InvalidateRoutes(func(*gateonv1.Route) bool { return true })
}

// hardeningMessage says what the WAF hardening fix changed, and what it does
// not touch.
func hardeningMessage(changed []string) string {
	const scope = " The gateway-wide WAF runs every attack family its category switches leave on " +
		"(ADR 0064; this fix does not change them), on routes without a WAF of their own; " +
		"a route's WAF middleware keeps its own settings, including its own audit-only."
	if len(changed) == 0 {
		return "The gateway-wide WAF was already on and blocking; nothing changed." + scope
	}
	return "Applied: " + strings.Join(changed, "; ") + "." + scope
}

// governorStats is the resource governor's status as the Diagnostics page
// reads it.
func governorStats(st resource.Status) *gateonv1.ResourceGovernorStats {
	return &gateonv1.ResourceGovernorStats{
		Active:                 st.Running,
		MemoryHooksCount:       int32(st.MemoryHooks),
		CpuHooksCount:          int32(st.CPUHooks),
		MemoryPressurePercent:  st.MemoryPercent,
		CpuPressurePercent:     st.CPUPercent,
		UnderPressure:          st.UnderPressure(),
		Sampled:                st.Sampled,
		ReadingsUnavailable:    st.Unreadable,
		MemoryThresholdPercent: st.MemoryThreshold,
		CpuThresholdPercent:    st.CPUThreshold,
		MemoryYardstick:        st.MemoryYardstick,
	}
}

// countPredictiveServices is how many HTTP services balance with the
// predictive policy, the only reader of the predictor's forecast.
func (s *ApiService) countPredictiveServices(ctx context.Context) int32 {
	if s.Services == nil {
		return 0
	}
	var n int32
	for _, svc := range s.Services.List(ctx) {
		if usesPredictor(svc) {
			n++
		}
	}
	return n
}

// usesPredictor reports whether svc is balanced by the predictive balancer:
// its policy names it and it is not a TCP or UDP service, which the L4
// balancer handles without it.
func usesPredictor(svc *gateonv1.Service) bool {
	switch strings.ToLower(svc.GetBackendType()) {
	case "tcp", "udp":
		return false
	}
	switch config.CanonicalLBPolicy(svc.GetLoadBalancerPolicy()) {
	case "ai_predictive", "intelligent":
		return true
	}
	return false
}

// AnalyzeConfig runs the AI Advisory over the live configuration and routes
// (ADR 0070).
func (s *ApiService) AnalyzeConfig(ctx context.Context, _ *gateonv1.AnalyzeConfigRequest) (*gateonv1.AnalyzeConfigResponse, error) {
	cfg := s.liveGlobalConfig(ctx)
	a := s.advisory().AnalyzeConfig(ctx, advisory.Gateway{Config: cfg, Routes: s.routeCoverage(ctx, cfg),
		ManagementWorldOpen: s.ManagementWorldOpen != nil && s.ManagementWorldOpen(cfg.GetManagement())})
	insights := make([]*gateonv1.AIInsight, 0, len(a.Insights))
	for _, in := range a.Insights {
		insights = append(insights, &gateonv1.AIInsight{Title: in.Title, Description: in.Description,
			Severity: in.Severity, Category: in.Category, Recommendation: in.Recommendation,
			SuggestedConfig: in.SuggestedConfig})
	}
	return &gateonv1.AnalyzeConfigResponse{Summary: a.Summary, Insights: insights, Engine: a.Engine, Notice: a.Notice}, nil
}

// AnalyzeLogs runs the Log Assistant over req's lines (ADR 0070).
func (s *ApiService) AnalyzeLogs(ctx context.Context, req *gateonv1.AnalyzeLogsRequest) (*gateonv1.AnalyzeLogsResponse, error) {
	a := s.advisory().AnalyzeLogs(ctx, s.liveGlobalConfig(ctx).GetAi(), req.GetLogs())
	return &gateonv1.AnalyzeLogsResponse{Analysis: a.Analysis, Local: a.Local, Engine: a.Engine, Notice: a.Notice}, nil
}

// TestAIProvider makes one call with the saved AI provider settings.
func (s *ApiService) TestAIProvider(ctx context.Context, _ *gateonv1.TestAIProviderRequest) (*gateonv1.TestAIProviderResponse, error) {
	r := s.advisory().Test(ctx, s.liveGlobalConfig(ctx).GetAi())
	return &gateonv1.TestAIProviderResponse{Ok: r.OK, Engine: r.Engine, Message: r.Message}, nil
}

// GetUpdateStatus reports what the last release check found (ADR 0085).
func (s *ApiService) GetUpdateStatus(context.Context, *gateonv1.GetUpdateStatusRequest) (*gateonv1.GetUpdateStatusResponse, error) {
	if s.Updates == nil {
		return &gateonv1.GetUpdateStatusResponse{Status: s.withUpgrade(s.noUpdateChecker())}, nil
	}
	return &gateonv1.GetUpdateStatusResponse{Status: s.withUpgrade(s.Updates.Status().Proto())}, nil
}

// withUpgrade adds what is known about installing releases (ADR 0087).
func (s *ApiService) withUpgrade(st *gateonv1.UpdateStatus) *gateonv1.UpdateStatus {
	if s.Upgrades == nil {
		st.Upgrade = &gateonv1.UpgradeStatus{Blocker: gateonv1.UpgradeBlocker_UPGRADE_BLOCKER_ORCHESTRATED}
		return st
	}
	st.Upgrade = s.Upgrades.View().Proto()
	return st
}

// InstallUpdate starts installing a release (ADR 0087). An administrator
// only, on every transport: the RBAC table asks for the right to change the
// global settings, and this asks for the role, because what it starts ends
// with root replacing the gateway's binary.
func (s *ApiService) InstallUpdate(ctx context.Context, req *gateonv1.InstallUpdateRequest) (*gateonv1.InstallUpdateResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if s.Upgrades == nil || s.Updates == nil {
		return nil, status.Error(codes.FailedPrecondition, upgrade.ErrBlocked.Error())
	}
	by := ""
	if claims, _ := callerClaims(ctx); claims != nil {
		by = claims.Username
	}
	if err := s.Upgrades.Install(req.GetVersion(), by, false); err != nil {
		return nil, installRefusal(err)
	}
	s.logAudit(ctx, "install_update", "global", "upgrade to "+req.GetVersion()+" requested")
	return &gateonv1.InstallUpdateResponse{Status: s.withUpgrade(s.Updates.Status().Proto())}, nil
}

// RollbackUpdate asks for the release the last upgrade replaced to be put
// back (ADR 0105). An administrator only, on every transport, for the reason
// InstallUpdate gives: it ends with root replacing the gateway's binary.
func (s *ApiService) RollbackUpdate(ctx context.Context, req *gateonv1.RollbackUpdateRequest) (*gateonv1.RollbackUpdateResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if s.Upgrades == nil || s.Updates == nil {
		return nil, status.Error(codes.FailedPrecondition, upgrade.ErrBlocked.Error())
	}
	by := ""
	if claims, _ := callerClaims(ctx); claims != nil {
		by = claims.Username
	}
	if err := s.Upgrades.Rollback(req.GetVersion(), by); err != nil {
		return nil, installRefusal(err)
	}
	s.logAudit(ctx, "rollback_update", "global", "rollback to "+req.GetVersion()+" requested")
	return &gateonv1.RollbackUpdateResponse{Status: s.withUpgrade(s.Updates.Status().Proto())}, nil
}

// installRefusal renders a refusal to start an install. Each is a state of
// the gateway the caller can read and act on, so none is Internal.
func installRefusal(err error) error {
	switch {
	case errors.Is(err, upgrade.ErrBusy):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, upgrade.ErrBlocked), errors.Is(err, upgrade.ErrNotOffered),
		errors.Is(err, upgrade.ErrNoPrevious), errors.Is(err, upgrade.ErrNeedsRestore):
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	return status.Error(codes.Internal, "the upgrade could not be started")
}

// CheckForUpdate asks the release source now. The checker spaces its
// fetches, so calling this in a loop asks the source no faster.
func (s *ApiService) CheckForUpdate(ctx context.Context, _ *gateonv1.CheckForUpdateRequest) (*gateonv1.CheckForUpdateResponse, error) {
	if s.Updates == nil {
		return &gateonv1.CheckForUpdateResponse{Status: s.withUpgrade(s.noUpdateChecker())}, nil
	}
	return &gateonv1.CheckForUpdateResponse{Status: s.withUpgrade(s.Updates.Check(ctx).Proto())}, nil
}

// noUpdateChecker is the status of a service built without a release checker:
// nothing is asked, so the check is reported as switched off.
func (s *ApiService) noUpdateChecker() *gateonv1.UpdateStatus {
	return selfupdate.Status{Current: s.Version, State: selfupdate.StateDisabled}.Proto()
}

func (s *ApiService) advisory() *advisory.Service {
	s.advisoryOnce.Do(func() { s.advisorySvc = advisory.New() })
	return s.advisorySvc
}

func (s *ApiService) liveGlobalConfig(ctx context.Context) *gateonv1.GlobalConfig {
	if s.Globals == nil {
		return nil
	}
	return s.Globals.Get(ctx)
}

// routeCoverage counts the enabled routes by what inspects them. A route that
// attaches a "waf" middleware runs that WAF instead of the gateway-wide one,
// in that middleware's mode -- so a route-level audit-only WAF on a gateway
// whose global WAF enforces is a route nothing blocks for.
func (s *ApiService) routeCoverage(ctx context.Context, global *gateonv1.GlobalConfig) advisory.Coverage {
	if s.Routes == nil || s.Middlewares == nil {
		return advisory.Coverage{}
	}
	return posture.Coverage(posture.Config{Global: global, Routes: s.Routes.List(ctx), Middlewares: s.Middlewares.All(ctx)})
}
