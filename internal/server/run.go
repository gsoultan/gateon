// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"net/http"
	"os"
	"runtime"
	"time"

	"connectrpc.com/connect"
	"github.com/gsoultan/gateon/internal/ai"
	"github.com/gsoultan/gateon/internal/api"
	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/auth/admission"
	"github.com/gsoultan/gateon/internal/authz/routebind"
	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/domain/canary"
	dentrypoint "github.com/gsoultan/gateon/internal/domain/entrypoint"
	dmw "github.com/gsoultan/gateon/internal/domain/middleware"
	"github.com/gsoultan/gateon/internal/domain/route"
	"github.com/gsoultan/gateon/internal/domain/service"
	dtls "github.com/gsoultan/gateon/internal/domain/tls"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/gsoultan/gateon/internal/middleware"
	mwsecurity "github.com/gsoultan/gateon/internal/middleware/security"
	wafmw "github.com/gsoultan/gateon/internal/middleware/security/waf"
	"github.com/gsoultan/gateon/internal/middleware/transform"
	"github.com/gsoultan/gateon/internal/phantom"
	"github.com/gsoultan/gateon/internal/resource"
	"github.com/gsoultan/gateon/internal/security"
	"github.com/gsoultan/gateon/internal/security/reputation"
	"github.com/gsoultan/gateon/internal/security/waf"
	"github.com/gsoultan/gateon/internal/security/waf/advisory"
	"github.com/gsoultan/gateon/internal/security/waf/bypasswatch"
	"github.com/gsoultan/gateon/internal/selfupdate"
	"github.com/gsoultan/gateon/internal/selfupdate/upgrade"
	"github.com/gsoultan/gateon/internal/server/entrypoint"
	"github.com/gsoultan/gateon/internal/server/handlers"
	"github.com/gsoultan/gateon/internal/server/readiness"
	"github.com/gsoultan/gateon/internal/server/sockets"
	"github.com/gsoultan/gateon/internal/syncutil"
	"github.com/gsoultan/gateon/internal/telemetry"
	gtls "github.com/gsoultan/gateon/internal/tls"
	"github.com/gsoultan/gateon/pkg/l4"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	"github.com/gsoultan/gateon/proto/gateon/v1/gateonv1connect"
	"google.golang.org/grpc"
)

// ShutdownTimeout is the maximum time to wait for servers to shut down gracefully.
const ShutdownTimeout = 30 * time.Second

// Run starts the gateway: gRPC server, REST mux, base handler, entrypoints, and proxy sync loop.
// It blocks until ctx is cancelled, then shuts down all servers gracefully and returns.
func Run(ctx context.Context, s *Server, uiHandler http.Handler) {
	var wg syncutil.WaitGroup
	l4Resolver := l4.NewResolver(s.RouteStore, s.ServiceStore)
	// An ipfilter on a TCP route (SSH, RDP, raw TCP) is enforced against the
	// connection's peer address, from the same lists the HTTP filter reads.
	l4Resolver.SetAddrFilters(s.MwStore, mwsecurity.NewAddrFilter)
	proxyInvalidator := NewServerProxyInvalidator(s, l4Resolver, s.RouteStore)
	if s.RedisClient != nil {
		proxyInvalidator = NewDistributedProxyInvalidator(proxyInvalidator, s.RedisClient)

		// Session revocations ride the same channel. The publisher goes onto
		// the auth service rather than into its constructor, so the trust
		// boundary gains no broker dependency; when Redis is absent this whole
		// block is skipped and the binding TTL remains the only mechanism,
		// exactly as before. See ADR 0012.
		//
		installBindingPublisher(s.AuthManager, s.RedisClient)
		wg.Go(func() {
			StartInvalidationListener(ctx, proxyInvalidator, s.AuthManager, reloadersOf(s), s.RedisClient)
		})
	}
	s.TLSManager = CreateTLSManager(s)
	var wafUpdater *wafmw.WAFUpdater
	if s.WafUpdater != nil {
		wafUpdater = s.WafUpdater.(*wafmw.WAFUpdater)
	}
	var clamavManager *security.ClamAVManager
	if s.ClamAVManager != nil {
		clamavManager = s.ClamAVManager.(*security.ClamAVManager)
	}
	var gov *resource.Governor
	if s.Governor != nil {
		gov = s.Governor
	}
	if gov != nil {
		gov.RegisterMemoryHook("proxy_cache", s.PurgeCache)
		gov.RegisterMemoryHook("telemetry_stats", telemetry.TrimShards)
	}
	fimScanner := startFIM(ctx, &wg)

	// The RL limiter is what the analysis loop reports its Neural Sentinel and
	// Graph Intelligence findings to (api.FindingLimiter); it sets its limits
	// through the eBPF holder, which leases them.
	var rlLimiter *ai.ReinforcementLearningLimiter
	if s.EbpfManager != nil {
		rlLimiter = ai.NewReinforcementLearningLimiter(s.EbpfManager)

		// Reclaim state for IPs that have gone quiet. The limiter's LRU already
		// bounds memory, but an entry only evicts under pressure: without this
		// an IP throttled once and never heard from again holds both a Go state
		// and a slot in a fixed-size BPF map indefinitely. The sweep is what
		// gives a client that backed off a way out.
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					rlLimiter.Sweep()
				}
			}
		}()
	}

	var ipReputation *reputation.IPReputationStore
	if s.IPReputation != nil {
		ipReputation = s.IPReputation.(*reputation.IPReputationStore)
	}

	wafRules, wafExceptions := resolveWafStores(ctx, s.WafRules, &WafToProxyInvalidator{proxyInvalidator})

	var phantomCore phantom.PhantomCore
	if s.Phantom != nil {
		phantomCore = s.Phantom
	}

	// One factory validates middleware config on every transport: the REST
	// handler's domain service below, and the Connect/gRPC service here.
	mwFactory := middleware.NewFactory(s.RedisClient, s.GlobalStore, s.EbpfManager, ipReputation, ".")
	setupToken := newSetupToken()
	// Looks for a newer release once a day, and only looks (ADR 0085). It
	// reads the saved settings at each check, so a change needs no restart.
	updates := selfupdate.New(s.Version, func() *gateonv1.UpdateConfig { return s.GlobalStore.Get(ctx).GetUpdate() })
	wg.Go(func() { updates.Run(ctx) })
	// Installs a release when an administrator asks, or on its own inside
	// the maintenance window when that is switched on (ADR 0087). It only
	// downloads and verifies; the root-owned helper replaces the binary.
	upgradeDirs := upgrade.Dirs{Data: config.DataDir(), State: upgrade.DefaultStateDir}
	upgrades := newUpgradeInstaller(s.Version, upgradeDirs, updates,
		func() *gateonv1.UpdateConfig { return s.GlobalStore.Get(ctx).GetUpdate() })
	wg.Go(func() { upgrades.Run(ctx) })
	wg.Go(func() { newCertRenewer(ctx, s).Run(ctx) })
	wg.Go(func() { newServiceTrustKeeper(s).Run(ctx) })
	apiService := api.NewApiService(api.ApiServiceConfig{
		Lifetime:           ctx,
		Version:            s.Version,
		Routes:             s.RouteStore,
		Services:           s.ServiceStore,
		Globals:            s.GlobalStore,
		EntryPoints:        s.EpStore,
		Middlewares:        s.MwStore,
		TLSOptions:         s.TLSOptStore,
		Auth:               s.AuthManager,
		Invalidator:        proxyInvalidator,
		TLSManager:         s.TLSManager,
		RouteStatsProvider: s.GetRouteStats,
		EbpfManager:        s.EbpfManager,
		WafUpdater:         wafUpdater,
		IPReputation:       ipReputation,
		ClamAVManager:      clamavManager,
		WafRules:           wafRules,
		WafExceptions:      wafExceptions,
		PhantomCore:        phantomCore,
		Governor:           gov,

		MiddlewareValidator: mwFactory,
		SetupToken:          setupToken,
		Throttles:           findingLimiter(rlLimiter),
		ManagementWorldOpen: entrypoint.ManagementListenerWorldOpen,
		Updates:             updates,
		Upgrades:            upgrades,
	})
	announceSetupToken(ctx, apiService, setupToken)
	if gov != nil {
		gov.RegisterCPUHook("ml_engine", func() {
			apiService.SetMLLowPower(true)
		})
	}
	// The binding guard holds only an administrator to attaching a
	// credential-injecting middleware to a route, or repointing a route (or its
	// service) that carries one; it runs inside the domain saves, so REST,
	// Connect/gRPC and config-import are all covered (ADR 0038).
	bindingGuard := routebind.NewGuard(s.RouteStore, s.ServiceStore, s.MwStore)
	routeService := route.NewService(s.RouteStore, proxyInvalidator, s.Logger, bindingGuard,
		route.NewTLSBindingCheck(s.MwStore, s.EpStore), apiService.RouteCertificates())
	serviceService := service.NewService(s.ServiceStore, s.RouteStore, proxyInvalidator, s.Logger, bindingGuard)
	epService := dentrypoint.NewService(s.EpStore, proxyInvalidator, s.Logger)

	// Tell the WAF which hostnames this gateway answers on, so the off-origin
	// redirect and SSRF rules have something trustworthy to compare a
	// destination against. Read through the store on every call rather than
	// snapshotted here: routes are hot-reloaded, and an origin list fixed at
	// startup would go stale the first time somebody added a vhost.
	// Background inside, not Run's ctx: this provider is invoked per request for
	// CORS origin checks, long after Run has returned. Binding it to the process
	// context would make every origin lookup fail the moment shutdown began, so
	// in-flight requests would lose their CORS answers mid-drain.
	//nolint:contextcheck // no request context reaches this callback; see above.
	wafmw.SetRouteOriginProvider(func() []string {
		return config.RouteOrigins(context.Background(), s.RouteStore)
	})
	mwService := dmw.NewService(s.MwStore, s.RouteStore, proxyInvalidator, mwFactory, wafmw.WAFCacheInvalidator{}, s.Logger,
		bindingGuard)
	tlsOptService := dtls.NewService(s.TLSOptStore, proxyInvalidator, s.Logger)
	canaryService := canary.NewService(ctx, serviceService, s.Logger)

	// The interceptor is not optional. This server carries the whole ApiService,
	// and HandleProxyOrLocal reaches it on Content-Type without consulting the
	// mux, so it bypasses both the REST permission checks and the Connect
	// interceptor below. Without it, any authenticated role reached all 51 RPCs
	// by sending application/grpc-web. See api_rbac.go.
	grpcServer := grpc.NewServer(
		grpc.MaxConcurrentStreams(10000),
		grpc.UnaryInterceptor(NewGRPCRBACInterceptor()),
	)
	gateonv1.RegisterApiServiceServer(grpcServer, apiService)
	// Internal API only: gRPC-Web for the dashboard.
	// We use our modern DefaultGRPCWebDetector which supports Connect and gRPC-Web.
	internalAPI := transform.NewDefaultGRPCWebDetector(grpcServer)
	mux := http.NewServeMux()

	// Register ConnectRPC handler for the internal API.
	// This provides high-performance binary communication for the dashboard.
	//
	// The interceptor is not optional. RBAC for the management API is enforced
	// per-endpoint inside the REST handlers, so mounting this handler bare gave
	// every migrated RPC an unauthorized path to the same service method. See
	// api_rbac.go.
	mux.Handle(apiConnectHandler(apiService))

	var mgmtConfig *gateonv1.ManagementConfig
	if gc := s.GlobalStore.Get(ctx); gc != nil {
		mgmtConfig = gc.Management
	}
	mgmtOrigins := BuildManagementOrigins(mgmtConfig)

	handlers.RegisterRESTHandlers(mux, apiService, &handlers.Deps{
		MgmtOrigins:        mgmtOrigins,
		RouteService:       routeService,
		ServiceService:     serviceService,
		EpService:          epService,
		MwService:          mwService,
		TLSOptService:      tlsOptService,
		CanaryService:      canaryService,
		AuthManager:        s.AuthManager,
		SetupToken:         setupToken,
		Version:            s.Version,
		StartTime:          s.StartTime(),
		RouteStatsProvider: s.GetRouteStats,
		RouteProblems:      s.proxyCache().RouteProblems,
		SecurityPosture: newPostureProvider(postureDeps{
			version: s.Version, globalStore: s.GlobalStore, clamav: clamavManager, waf: wafUpdater,
			fimScanner: fimScanner, ebpf: s.EbpfManager,
			routes: routeService, middlewares: mwService, entryPoints: epService,
		}),
		InvalidateAllProxies: func() {
			s.InvalidateRouteProxies(func(*gateonv1.Route) bool { return true })
		},
	})

	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.HandleProxyOrLocal(w, r, grpcServer, internalAPI, mux)
	})
	mgmtCors := BuildManagementCORS(mgmtConfig)
	s.MgmtCORS = mgmtCors

	baseHandler := CreateBaseHandler(uiHandler, BaseHandlerDeps{
		ProxyHandler: proxyHandler,
		RouteStore:   s.RouteStore,
		GlobalReg:    s.GlobalStore,
		Auth:         s.AuthManager,
		// One budget per client across sign-in, the 2FA steps and setup,
		// on every transport (ADR 0053).
		PublicAuth:  admission.NewSources(admission.AttemptsPerMinute()),
		MgmtCORS:    mgmtCors,
		MgmtOrigins: mgmtOrigins,
	}, internalAPI, mux)
	tlsConfig, err := s.TLSManager.GetTLSConfig()
	if err != nil {
		logger.Fatal("failed to initialize tls", "error", err)
	}
	// When global TLS is not explicitly enabled but at least one entrypoint
	// has TLS turned on, create a minimal TLS config so that SNI can
	// dynamically serve per-route certificates.
	if tlsConfig == nil && anyEntrypointTLS(ctx, s.EpStore) {
		tlsConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
		}
		logger.L.LogInfo("created base TLS config for entrypoint-level TLS (global TLS not enabled)")
	}
	SetupSNI(tlsConfig, s.TLSManager, SNIDeps{
		RouteStore:  s.RouteStore,
		GlobalStore: s.GlobalStore,
		TLSOptStore: s.TLSOptStore,
	})

	shutdownReg := &entrypoint.ShutdownRegistry{}
	var pCore entrypoint.PhantomCore
	if s.Phantom != nil {
		pCore = s.Phantom
	}

	// The configuration database is watched for /readyz and gateon_config_db_up
	// from before the listeners open, so the first probe already knows.
	wg.Go(func() { readiness.WatchDatabase(ctx, configDatabasePinger(s.AuthManager)) })
	// Routes an upgrade left refusing every request or matching none are said
	// once at start, not when a request first reaches them (OPS-N4). Off the
	// start path: it builds every route's middlewares.
	wg.Go(func() { s.proxyCache().WarnRouteProblems(ctx) })
	// The sockets the service manager kept open while the previous process
	// was replaced (ADR 0092): a listener bound where one of them is serves
	// from it, and the connections that arrived meanwhile are waiting in it.
	kept := sockets.Inherit()
	//nolint:contextcheck // listeners stop through shutdownReg, not a context; StartServers takes none.
	if err := entrypoint.StartServers(s.EpStore, s.Port, baseHandler, internalAPI, tlsConfig, s.TLSManager, &wg, shutdownReg, entrypoint.WrapL4Resolver(l4Resolver), mgmtConfig, s.GlobalStore, pCore, kept); err != nil {
		// Exits non-zero, so a service manager restarts the gateway rather than
		// leaving it running with no management plane.
		logger.Fatal("refusing to run without a management plane", "error", err)
	}
	// Every entrypoint has taken its socket or bound a new one. What is left
	// belongs to an entrypoint that no longer exists.
	kept.DiscardUnclaimed()
	// Initialize metrics subsystem
	telemetry.InitStartTime()
	registerTelemetryProviders(s)
	metricsStop := make(chan struct{})
	telemetry.StartSystemMetricsCollector(metricsStop)
	go telemetry.StartCacheMetricsLoop(ctx)
	// Continuously run the security analysis engine so reputation / coordinated-
	// scan / multi-IP threats are recorded even when no operator has the
	// Diagnostics page open; these feed the correlation engine and incidents.
	analysisInterval := time.Minute
	if os.Getenv("GATEON_TEST") == "1" {
		analysisInterval = 5 * time.Second
	}
	wg.Go(func() { apiService.RunSecurityAnalysisLoop(ctx, analysisInterval) })

	// Start TLS certificate expiry monitoring
	certInfos := collectCertInfos(ctx, s, s.TLSManager)
	telemetry.StartTLSCertMonitor(certInfos, metricsStop)

	// No port here: the management listener logged its own address, and
	// s.Port is only its last fallback -- naming it said "started" on a port
	// nothing listened on.
	logger.L.LogInfo("Gateon API Gateway started")
	// Every listener has bound or said why not, so readiness now means
	// something: answer an upgrade helper that is waiting for this version.
	wg.Go(func() { upgrade.Confirm(ctx, s.Version, upgradeDirs, gatewayReady) })

	wg.Go(func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.SyncProxies()
				// Heartbeat log for live observability
				logger.L.LogDebug("gateway heartbeat", "active_proxies", s.proxyCache().Count())
				// What the rate-limited log lines left out, once their
				// interval has passed, even if that kind of line has not
				// happened since (ADR 0061).
				logger.ReportDue(time.Now())
			}
		}
	})

	// The WAF's advisory worker is asked from here, off the request path,
	// and no longer once the gateway is told to stop (ADR 0104). It returns
	// at once on a gateway with no worker.
	wg.Go(func() { advisory.Shared().Run(ctx) })
	// The bypass watch's counts live in one goroutine, which stops with the
	// gateway (ADR 0107). It returns at once when the watch is off.
	wg.Go(func() { bypasswatch.Shared().Run(ctx) })

	<-ctx.Done()
	logger.L.LogInfo("shutting down gracefully")
	logger.FlushReports()
	// Background, not ctx: ctx is the thing that just fired. Deriving the
	// shutdown deadline from it would hand ShutdownAll an already-cancelled
	// context and collapse the graceful drain into an immediate close.
	//nolint:contextcheck // the drain deliberately outlives the signal that started it.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	shutdownReg.ShutdownAll(shutdownCtx)
	grpcServer.GracefulStop()
	if s.RedisClient != nil {
		if closer, ok := s.RedisClient.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}
	_ = s.Close()
	close(metricsStop)
	wg.Wait()
	// Last, once no listener is serving: a request still in a WASM middleware
	// would find its guest closed. The drain's context, for the reason above.
	transform.CloseWasmModules(shutdownCtx) //nolint:contextcheck // ctx has already fired; see shutdownCtx.
	logger.L.LogInfo("shutdown complete")
}

// newUpgradeInstaller builds the gateway's half of an install for the
// running version: what downloads, verifies and asks, with this build's own
// release keys.
func newUpgradeInstaller(version string, dirs upgrade.Dirs, checker *selfupdate.Checker, cfg func() *gateonv1.UpdateConfig) *upgrade.Installer {
	keys := selfupdate.ReleaseKeys()
	return upgrade.NewInstaller(upgrade.Options{
		Version:  version,
		DataDir:  dirs.Data,
		StateDir: dirs.State,
		Checker:  checker,
		Config:   cfg,
		Stager: upgrade.Stager{
			DataDir: dirs.Data,
			Keys:    keys,
			Fetch:   selfupdate.NewDownloader(version),
			Arch:    runtime.GOARCH,
		},
		HasKey: len(keys) > 0,
	})
}

// gatewayReady is what /readyz answers 200 for.
func gatewayReady() bool {
	return telemetry.PathStatsStoreReady() && len(readiness.NotReady()) == 0
}

// configDatabasePinger pings whichever user database the auth holder holds
// now -- setup installs one on a first run -- and answers nil while it holds
// none, since a gateway that has not been set up has no database to lose.
func configDatabasePinger(svc auth.Service) readiness.Pinger {
	return func(ctx context.Context) error {
		if !auth.Available(svc) {
			return nil
		}
		inner := svc
		if h, ok := svc.(*auth.Holder); ok {
			inner = h.Get()
		}
		withDB, ok := inner.(interface{ DB() *sql.DB })
		if !ok || withDB.DB() == nil {
			return nil
		}
		return withDB.DB().PingContext(ctx)
	}
}

// registerTelemetryProviders points the metrics snapshot at the server's live
// subsystems. The snapshot reads nothing it is not given here, so a provider
// missing from this list is a set of dashboard tiles stuck at zero.
func registerTelemetryProviders(s *Server) {
	telemetry.SetEbpfManager(s.EbpfManager)
	telemetry.SetTargetHealthProvider(s.proxyCache())
	telemetry.SetVersion(s.Version)
	telemetry.SetDetectorStatusProvider(func() (bool, bool) {
		return api.DetectorStatus(config.GetGlobalConfig().GetAnomalyDetection())
	})
	if s.Phantom != nil {
		telemetry.SetTitanProvider(s.Phantom)
	}
	if s.Governor != nil {
		telemetry.SetGovernorProvider(s.Governor)
	}
}

// collectCertInfos gathers TLS certificate info from global TLS config and TLS Manager for expiry monitoring.
func collectCertInfos(ctx context.Context, s *Server, tlsManager gtls.TLSManager) []telemetry.CertInfo {
	var certs []telemetry.CertInfo
	seen := make(map[string]bool)

	// Collect from TLS Manager (handles both global config and environment variables)
	if tlsManager != nil {
		for _, c := range tlsManager.Certificates() {
			if c.CertFile == "" || c.KeyFile == "" {
				continue
			}
			key := c.CertFile + ":" + c.KeyFile
			if seen[key] {
				continue
			}
			seen[key] = true
			certs = append(certs, telemetry.CertInfo{
				CertName: c.Name,
				CertFile: c.CertFile,
				KeyFile:  c.KeyFile,
			})
		}
	}

	// Double-check with GlobalStore for any that might have been added dynamically
	gc := s.GlobalStore.Get(ctx)
	if gc != nil && gc.Tls != nil {
		for _, c := range gc.Tls.Certificates {
			if c.CertFile == "" || c.KeyFile == "" {
				continue
			}
			key := c.CertFile + ":" + c.KeyFile
			if seen[key] {
				continue
			}
			seen[key] = true
			certs = append(certs, telemetry.CertInfo{
				CertName: c.Name,
				CertFile: c.CertFile,
				KeyFile:  c.KeyFile,
			})
		}
	}

	return certs
}

// anyEntrypointTLS returns true if at least one entrypoint has TLS enabled.
//
// Takes the caller's context rather than reaching for Background: this runs
// during startup from Run, which already holds the process context, and a
// SIGTERM arriving mid-boot should stop the store read like anything else.
func anyEntrypointTLS(ctx context.Context, epStore config.EntryPointStore) bool {
	for _, ep := range epStore.List(ctx) {
		if ep.Tls != nil && ep.Tls.Enabled {
			return true
		}
	}
	return false
}

// resolveWafStores returns the WAF rule and exception stores to wire into the
// server, or nil when no usable store was supplied.
//
// The parameter is `any` and arrives from WithWafRules, which main.go calls
// with waf.GetStore() whether or not the store opened. When the management
// database is unreachable that is a *waf.Store holding nil, and an interface
// holding a nil pointer is not equal to nil -- so the `!= nil` guard this
// replaces read "a store is present" at exactly the moment it was not, and the
// first method call dereferenced the nil receiver on its own mutex. A bad
// database URL killed the process at boot instead of starting it without WAF
// rule persistence. Comma-ok plus an explicit nil check covers both that shape
// and a value of some entirely different type.
func resolveWafStores(ctx context.Context, v any, inv *WafToProxyInvalidator) (*waf.Store, *waf.ExceptionStore) {
	rules, ok := v.(*waf.Store)
	if !ok || rules == nil {
		return nil, nil
	}
	rules.SetInvalidator(inv)
	exceptions := rules.Exceptions(ctx)
	exceptions.SetInvalidator(inv)
	return rules, exceptions
}

// newSetupToken is the token first-run setup will require: GATEON_SETUP_TOKEN
// when the operator set a usable one, otherwise a random one. See ADR 0021.
func newSetupToken() *auth.SetupToken {
	t, err := auth.NewSetupToken(os.Getenv("GATEON_SETUP_TOKEN"))
	if err == nil {
		return t
	}
	logger.L.LogError("ignoring GATEON_SETUP_TOKEN; a random setup token is used instead", "error", err)
	if t, err = auth.NewSetupToken(""); err != nil {
		logger.Fatal("failed to generate a setup token", "error", err)
	}
	return t
}

// announceSetupToken tells the operator the setup token when this start needs
// one: in this log and in the data directory, the two places someone with the
// host or the container can read and a caller on the management port cannot.
// A token the operator supplied is not repeated back to them.
func announceSetupToken(ctx context.Context, svc *api.ApiService, token *auth.SetupToken) {
	req, err := svc.IsSetupRequired(ctx, &gateonv1.IsSetupRequiredRequest{})
	if err != nil || !req.GetRequired() {
		return
	}
	if token.FromEnv() {
		logger.L.LogWarn("first-run setup is open and requires the token in GATEON_SETUP_TOKEN")
		return
	}
	path, err := token.Publish(config.DataDir())
	if err != nil {
		logger.L.LogError("could not write the setup token file; the token is only in this log", "error", err)
	}
	logger.L.LogWarn("first-run setup is open and requires this setup token",
		"setup_token", token.Value(), "file", path)
}

// apiConnectHandler mounts ApiService for ConnectRPC. RBAC is outermost; inside
// it, api.StatusInterceptor carries the service's gRPC statuses across as
// Connect codes, so a refusal reaches the dashboard as the answer it is.
func apiConnectHandler(apiService *api.ApiService) (string, http.Handler) {
	return gateonv1connect.NewApiServiceHandler(
		api.NewConnectHandler(apiService),
		connect.WithInterceptors(NewConnectRBACInterceptor(), api.StatusInterceptor()),
	)
}

// findingLimiter is rl as the API's FindingLimiter, or nil when there is none:
// a nil *ReinforcementLearningLimiter inside the interface would not compare
// equal to nil, and the analysis loop would call it.
func findingLimiter(rl *ai.ReinforcementLearningLimiter) api.FindingLimiter {
	if rl == nil {
		return nil
	}
	return rl
}
