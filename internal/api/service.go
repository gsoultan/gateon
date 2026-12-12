// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/gsoultan/gateon/internal/ai/advisory"
	"github.com/gsoultan/gateon/internal/audit"
	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/authz/routebind"
	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/domain/entrypoint"
	dmw "github.com/gsoultan/gateon/internal/domain/middleware"
	"github.com/gsoultan/gateon/internal/domain/proxy"
	"github.com/gsoultan/gateon/internal/domain/publish"
	"github.com/gsoultan/gateon/internal/domain/route"
	"github.com/gsoultan/gateon/internal/domain/service"
	dtls "github.com/gsoultan/gateon/internal/domain/tls"
	"github.com/gsoultan/gateon/internal/ebpf"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/gsoultan/gateon/internal/middleware"
	wafmw "github.com/gsoultan/gateon/internal/middleware/security/waf"
	"github.com/gsoultan/gateon/internal/phantom"
	"github.com/gsoultan/gateon/internal/request"
	"github.com/gsoultan/gateon/internal/resource"
	"github.com/gsoultan/gateon/internal/security"
	"github.com/gsoultan/gateon/internal/security/reputation"
	"github.com/gsoultan/gateon/internal/security/waf"
	gtls "github.com/gsoultan/gateon/internal/tls"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	"google.golang.org/grpc/peer"
)

// ApiService implements gateonv1.ApiServiceServer.
type ApiService struct {
	gateonv1.UnimplementedApiServiceServer
	Lifetime           context.Context
	Version            string
	Routes             config.RouteStore
	Services           config.ServiceStore
	Globals            config.GlobalConfigStore
	EntryPoints        config.EntryPointStore
	Middlewares        config.MiddlewareStore
	TLSOptions         config.TLSOptionStore
	Auth               auth.Service
	Invalidator        proxy.Invalidator
	TLSManager         gtls.TLSManager
	RouteStatsProvider RouteStatsProvider
	EbpfManager        ebpf.Manager
	WafUpdater         *wafmw.WAFUpdater
	IPReputation       *reputation.IPReputationStore
	ClamAVManager      *security.ClamAVManager
	WafRules           *waf.Store
	WafExceptions      *waf.ExceptionStore
	PhantomCore        phantom.PhantomCore
	Governor           *resource.Governor

	// MiddlewareValidator proves a middleware's config can be built before it is
	// persisted -- the middleware factory, in production. Nil skips the check,
	// exactly as the domain service does when constructed without one.
	MiddlewareValidator dmw.ConfigValidator

	// SetupToken is the one-time token Setup requires; nil keeps setup closed.
	SetupToken *auth.SetupToken

	// Throttles is the RL limiter the analysis loop reports its findings to;
	// see throttleRepeatedFindings. Nil throttles nothing.
	Throttles FindingLimiter

	// ManagementWorldOpen: see ApiServiceConfig. Nil reports the listener closed.
	ManagementWorldOpen func(*gateonv1.ManagementConfig) bool

	// Updates: see ApiServiceConfig. Nil reports the release check as off.
	Updates UpdateChecker
	// Upgrades: see ApiServiceConfig. Nil reports installing as unavailable.
	Upgrades UpgradeInstaller

	// Performance caches for Diagnostics & Security Hub
	publicIPCache    atomic.Pointer[string]
	cfReachableCache atomic.Bool
	cfLatencyCache   atomic.Pointer[time.Duration]
	anomaliesCache   atomic.Pointer[[]*gateonv1.Anomaly]
	mlLowPowerUntil  atomic.Int64 // UnixNano when low power lapses; 0 is off
	// coldAnomalies runs one detection pass for every Diagnostics caller that
	// arrives before the analysis loop has published its first.
	coldAnomalies singleflight.Group

	// advisory serves AnalyzeConfig, AnalyzeLogs and TestAIProvider. One per
	// service, so the AI provider's concurrency bound and summary cache hold
	// across REST, Connect and gRPC (ADR 0070).
	advisoryOnce sync.Once
	advisorySvc  *advisory.Service

	// publishOnce builds the publish service once, because it holds the
	// limit on concurrent publishes (ADR 0115).
	publishOnce sync.Once
	publishSvc  *publish.Service

	// appliesOnChange is set when the global store reports every change it
	// stores (config.GlobalRegistry does), so the running subsystems are
	// reconfigured from that report, whoever wrote the change. Unset -- a bare
	// literal, as the tests build one -- UpdateGlobalConfig applies its own.
	appliesOnChange bool
	// geoip loads the GeoIP databases a save names; nil is telemetry's.
	geoip *geoipLoaders
}

// mlLowPowerHold is how long one report of CPU pressure keeps the ML engine in
// low power: three of the resource governor's five-second samples. The
// governor reports on every sample while the pressure lasts, so the hold is
// renewed for as long as the machine is busy and lapses soon after it is not.
const mlLowPowerHold = 15 * time.Second

// SetMLLowPower puts the ML engine in low-power mode for mlLowPowerHold, or
// takes it out at once.
//
// It used to be a latch. The governor's CPU hook sets it on every sample above
// 90% and nothing ever cleared it, so one busy moment cut the isolation forest
// from 100 trees to 25 for the life of the process.
func (s *ApiService) SetMLLowPower(enabled bool) {
	if !enabled {
		s.mlLowPowerUntil.Store(0)
		return
	}
	s.mlLowPowerUntil.Store(time.Now().Add(mlLowPowerHold).UnixNano())
}

// mlLowPowerActive reports whether the ML engine is in low-power mode at now.
func (s *ApiService) mlLowPowerActive(now time.Time) bool {
	return now.UnixNano() < s.mlLowPowerUntil.Load()
}

// GetGlobals returns the global config store for REST handlers.
func (s *ApiService) GetGlobals() config.GlobalConfigStore {
	return s.Globals
}

// GetTLSManager returns the TLS manager.
func (s *ApiService) GetTLSManager() gtls.TLSManager {
	return s.TLSManager
}

// GetEbpfManager returns the eBPF manager.
func (s *ApiService) GetEbpfManager() ebpf.Manager {
	return s.EbpfManager
}

// GetInvalidator returns the proxy invalidator.
func (s *ApiService) GetInvalidator() proxy.Invalidator {
	return s.Invalidator
}

// GetClamAVStatus returns the ClamAV installation status.
func (s *ApiService) GetClamAVStatus(ctx context.Context) bool {
	if s.ClamAVManager == nil {
		return false
	}
	return s.ClamAVManager.IsInstalled(ctx)
}

// Close closes the ApiService resources.
func (s *ApiService) Close() error {
	if auth.Available(s.Auth) {
		return s.Auth.Close()
	}
	return nil
}

func (s *ApiService) logAudit(ctx context.Context, action, resource, details string) {
	userID := "system"
	if claims, _ := callerClaims(ctx); claims != nil {
		userID = claims.ID
	}

	ip := "0.0.0.0"
	if p, ok := peer.FromContext(ctx); ok {
		ip = p.Addr.String()
	} else if rs := request.GetRequestStateFromContext(ctx); rs != nil && rs.ClientRemoteAddr != "" {
		// Connect and the REST handlers that call into this service run over
		// net/http, where there is no gRPC peer; the entrypoint has recorded
		// the trust-resolved client address.
		ip = rs.ClientRemoteAddr
	}

	audit.Log(ctx, userID, action, resource, details, ip)
}

// callerAddr is the address a sign-in is counted against (ADR 0050): the
// client address the entrypoint resolved under the operator's trust setting,
// or else the transport peer. "" when neither is known, which the lockout
// treats as one shared source.
func callerAddr(ctx context.Context) string {
	if rs := request.GetRequestStateFromContext(ctx); rs != nil && rs.ClientRemoteAddr != "" {
		return rs.ClientRemoteAddr
	}
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		return p.Addr.String()
	}
	return ""
}

func (s *ApiService) InstallClamav(ctx context.Context, req *gateonv1.InstallClamavRequest) (*gateonv1.InstallClamavResponse, error) {
	if s.ClamAVManager == nil {
		return &gateonv1.InstallClamavResponse{Success: false, Message: "ClamAV manager not initialized"}, nil
	}
	if err := s.requireHostAdmin(ctx); err != nil {
		return nil, err
	}

	// Update global config with the new installation mode
	var clamav *gateonv1.ClamavConfig
	err := s.editGlobal(ctx, func(gc *gateonv1.GlobalConfig) {
		if gc.Waf == nil {
			gc.Waf = &gateonv1.WafConfig{}
		}
		if gc.Waf.Clamav == nil {
			gc.Waf.Clamav = &gateonv1.ClamavConfig{}
		}
		gc.Waf.Clamav.InstallationMode = req.Mode
		clamav = gc.Waf.Clamav
	})
	if err != nil {
		return &gateonv1.InstallClamavResponse{Success: false, Message: "Failed to update configuration: " + err.Error()}, nil
	}

	// Apply the requested mode to the manager directly so it does not depend on
	// the config-change supervisor wiring being present (e.g. in tests). This is
	// idempotent with the supervisor's own reconcile.
	s.ClamAVManager.Reconfigure(ctx, clamav)

	// Validate prerequisites synchronously so the operator gets an immediate,
	// actionable error (missing Docker, no package manager, insufficient
	// privileges) instead of a silent background failure.
	if err := s.ClamAVManager.Preflight(req.SudoPassword); err != nil {
		return &gateonv1.InstallClamavResponse{Success: false, Message: err.Error()}, nil
	}

	// The actual install (docker pull / apt install / freshclam DB download) can
	// take several minutes — far longer than an HTTP request should block. Run it
	// on a detached context so it is not cancelled when this request returns.
	go func() {
		if err := s.ClamAVManager.EnsureInstalled(s.detached(), req.SudoPassword); err != nil {
			logger.L.LogError("ClamAV background installation failed", "error", err)
		}
	}()

	s.logAudit(ctx, "install", "clamav", fmt.Sprintf("ClamAV installation initiated (mode: %s)", req.Mode))

	return &gateonv1.InstallClamavResponse{Success: true, Message: "Installation started successfully"}, nil
}

func (s *ApiService) UninstallClamav(ctx context.Context, req *gateonv1.UninstallClamavRequest) (*gateonv1.UninstallClamavResponse, error) {
	if s.ClamAVManager == nil {
		return &gateonv1.UninstallClamavResponse{Success: false, Message: "ClamAV manager not initialized"}, nil
	}
	if err := s.requireHostAdmin(ctx); err != nil {
		return nil, err
	}

	// Validate prerequisites synchronously so the operator gets an immediate,
	// actionable error (missing Docker, no package manager, insufficient
	// privileges) instead of a silent background failure.
	if err := s.ClamAVManager.PreflightUninstall(req.SudoPassword); err != nil {
		return &gateonv1.UninstallClamavResponse{Success: false, Message: err.Error()}, nil
	}

	// Removal (docker rm / apt remove) can take a while, so detach it from the
	// request lifecycle on a background context just like installation.
	go func() {
		if err := s.ClamAVManager.Uninstall(s.detached(), req.SudoPassword); err != nil {
			logger.L.LogError("ClamAV background uninstallation failed", "error", err)
		}
	}()

	s.logAudit(ctx, "uninstall", "clamav", "ClamAV uninstallation initiated")

	return &gateonv1.UninstallClamavResponse{Success: true, Message: "Uninstallation started successfully"}, nil
}

// GetClamavScanStatus reports the current scan state and starts nothing.
//
// It exists because the dashboard needs to poll, and the only endpoint that
// could answer "is a scan running?" was RunDeepScan — which answers by starting
// one if the answer is no. A status read that mutates is a trap: the Security
// Hub called it on mount, so opening the page launched a full filesystem scan
// on any host with ClamAV installed, and wrote an audit entry saying so.
//
// LastScan is empty until a scan has run. It was Go's zero time, which the
// Security page printed as "Last scan: Jan 1, 00:00" on a gateway that had
// never scanned.
func (s *ApiService) GetClamavScanStatus(_ context.Context, _ *gateonv1.GetClamavScanStatusRequest) (*gateonv1.GetClamavScanStatusResponse, error) {
	if s.ClamAVManager == nil {
		return &gateonv1.GetClamavScanStatusResponse{Success: false, Message: "ClamAV manager not initialized"}, nil
	}

	status := s.ClamAVManager.GetScanStatus()
	return &gateonv1.GetClamavScanStatusResponse{
		Success: true,
		Status: &gateonv1.DeepScanStatus{
			IsRunning:  status.IsRunning,
			LastScan:   rfc3339OrEmpty(status.LastScan),
			LastError:  status.LastError,
			LastResult: status.LastResult,
		},
	}, nil
}

func (s *ApiService) RunDeepScan(ctx context.Context, _ *gateonv1.RunDeepScanRequest) (*gateonv1.RunDeepScanResponse, error) {
	if s.ClamAVManager == nil {
		return &gateonv1.RunDeepScanResponse{Success: false, Message: "ClamAV manager not initialized"}, nil
	}

	if !s.ClamAVManager.IsInstalled(ctx) {
		return &gateonv1.RunDeepScanResponse{Success: false, Message: "ClamAV is not installed"}, nil
	}

	status := s.ClamAVManager.GetScanStatus()
	if !status.IsRunning {
		// Run scan in background as it can take a long time
		// A full scan runs for minutes and must not die with this RPC, so the
		// parent is deliberately the process lifetime rather than the request.
		//nolint:contextcheck // detaching from the request is the intent; see detached().
		go s.ClamAVManager.RunFullScan(s.detached())
		s.logAudit(ctx, "run_scan", "clamav", "Deep scan initiated")
		// Refresh status to show it's now running
		status = s.ClamAVManager.GetScanStatus()
	}

	return &gateonv1.RunDeepScanResponse{
		Success: true,
		Message: "Deep scan operation processed",
		Status: &gateonv1.DeepScanStatus{
			IsRunning:  status.IsRunning,
			LastScan:   rfc3339OrEmpty(status.LastScan),
			LastError:  status.LastError,
			LastResult: status.LastResult,
		},
	}, nil
}

// detached returns the context for work that must outlive the RPC that started
// it. It is the process-lifetime context, so a multi-minute install is not
// cancelled when the request returns but is still cancelled when the gateway
// shuts down — context.Background() gave the first property and not the second,
// which left these goroutines answerable to nothing.
//
// Falls back to Background when unset, because tests construct ApiService as a
// bare struct literal.
func (s *ApiService) detached() context.Context {
	if s.Lifetime != nil {
		return s.Lifetime
	}
	return context.Background()
}

// NewApiService creates an ApiService from config (Factory pattern).
func NewApiService(cfg ApiServiceConfig) *ApiService {
	s := &ApiService{
		Lifetime:           cfg.Lifetime,
		Version:            cfg.Version,
		Routes:             cfg.Routes,
		Services:           cfg.Services,
		Globals:            cfg.Globals,
		EntryPoints:        cfg.EntryPoints,
		Middlewares:        cfg.Middlewares,
		TLSOptions:         cfg.TLSOptions,
		Auth:               cfg.Auth,
		Invalidator:        cfg.Invalidator,
		TLSManager:         cfg.TLSManager,
		RouteStatsProvider: cfg.RouteStatsProvider,
		EbpfManager:        cfg.EbpfManager,
		WafUpdater:         cfg.WafUpdater,
		ClamAVManager:      cfg.ClamAVManager,
		WafRules:           cfg.WafRules,
		WafExceptions:      cfg.WafExceptions,
		PhantomCore:        cfg.PhantomCore,
		Governor:           cfg.Governor,

		MiddlewareValidator: cfg.MiddlewareValidator,
		SetupToken:          cfg.SetupToken,
		Throttles:           cfg.Throttles,
		ManagementWorldOpen: cfg.ManagementWorldOpen,
		Updates:             cfg.Updates,
		Upgrades:            cfg.Upgrades,
	}

	s.applyEveryGlobalChange(cfg.Globals)

	if cfg.IPReputation != nil {
		s.IPReputation = cfg.IPReputation
	} else if cfg.Globals != nil {
		if gc := cfg.Globals.Get(context.Background()); gc != nil && gc.SecurityAdvanced != nil && gc.SecurityAdvanced.IpReputation != nil {
			s.IPReputation = reputation.NewIPReputationStore(gc.SecurityAdvanced.IpReputation)
			// Its refresh loop lives as long as the gateway, and no longer.
			s.IPReputation.Start(s.detached())
		}
	}

	return s
}

// The Connect and gRPC transports change configuration through the same domain
// services the REST handlers use, built here over the stores this struct
// already holds.
//
// They used to write to the stores directly and carry their own copy of the
// rules, and the copy was always behind. A route saved here needed no service
// and no rule; an entrypoint needed no address; a middleware was persisted
// without the factory ever proving it could be built; deleting one left every
// route still naming it -- an id the router silently skips, so a route given a
// WAF or an auth middleware ran without it while the RPC reported success; and
// deleting a service invalidated nothing, because the predicate looked for an
// id that had just been cleared. The same shape as the authorization gap these
// transports once had: one operation, two implementations, one maintained.
//
// Built per call rather than injected: the services are stateless wrappers over
// the stores, and constructing them here means a bare ApiService literal --
// which is how the tests build one -- gets the rules too, instead of a fallback
// that skips them.

// bindingGuard holds the credential-binding rule (ADR 0038). Built per call
// like the domain services above, so a bare ApiService literal with the stores
// set is guarded too, and constructed from the same stores the RPCs read.
func (s *ApiService) bindingGuard() *routebind.Guard {
	return routebind.NewGuard(s.Routes, s.Services, s.Middlewares)
}

func (s *ApiService) routeService() route.Service {
	return route.NewService(s.Routes, s.invalidator(), logger.Default(), s.bindingGuard(),
		route.NewTLSBindingCheck(s.Middlewares, s.EntryPoints), s.RouteCertificates())
}

func (s *ApiService) serviceService() service.Service {
	return service.NewService(s.Services, s.Routes, s.invalidator(), logger.Default(), s.bindingGuard())
}

func (s *ApiService) entryPointService() entrypoint.Service {
	return entrypoint.NewService(s.EntryPoints, s.invalidator(), logger.Default())
}

func (s *ApiService) tlsOptionService() dtls.Service {
	return dtls.NewService(s.TLSOptions, s.invalidator(), logger.Default())
}

func (s *ApiService) middlewareService() dmw.Service {
	return dmw.NewService(s.Middlewares, s.Routes, s.invalidator(), s.MiddlewareValidator,
		wafmw.WAFCacheInvalidator{}, logger.Default(), s.bindingGuard())
}

// invalidator is the proxy invalidator, or one that does nothing when the
// service was built without one. The domain services require one; whether an
// RPC proceeds at all is decided by the store guards on each method.
func (s *ApiService) invalidator() proxy.Invalidator {
	if s.Invalidator != nil {
		return s.Invalidator
	}
	return unwiredInvalidator{}
}

type unwiredInvalidator struct{}

func (unwiredInvalidator) InvalidateRoute(string)                      {}
func (unwiredInvalidator) InvalidateRoutes(func(*gateonv1.Route) bool) {}
func (unwiredInvalidator) InvalidateTLS()                              {}
func (unwiredInvalidator) InvalidateWAF()                              {}

// callerClaims resolves the caller's verified claims from the request context.
//
// present is false only when there is no claims value at all, which means the
// authenticating middleware never ran; callerMayWrite and
// handlers.RequirePermission both read that as "auth is disabled" and permit.
// present true with claims nil means a value was there and could not be read
// as *auth.Claims -- that establishes nothing about who is calling, so every
// caller must refuse rather than continue.
//
// It exists so the raw context key is read in one place. InjectContext takes
// `claims any` and stores whatever it is handed, and the JWT middleware hands
// it jwt.MapClaims, so an unreadable value is reachable by construction. A
// handler that cannot touch the raw value cannot mis-assert it; this is the
// same rule rbac.go's callerClaims enforces for internal/server/handlers.
func callerClaims(ctx context.Context) (claims *auth.Claims, present bool) {
	v := ctx.Value(middleware.UserContextKey)
	if v == nil {
		return nil, false
	}
	c, ok := v.(*auth.Claims)
	if !ok {
		return nil, true
	}
	return c, true
}

// mapBindingRefusal renders a domain refusal of a credential-binding change
// (ADR 0038) as PermissionDenied, so it is not surfaced to the caller as an
// Unknown error the way any other save failure would be. Other errors pass
// through unchanged.
func mapBindingRefusal(err error) error {
	if errors.Is(err, routebind.ErrRequiresAdmin) {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	return err
}
