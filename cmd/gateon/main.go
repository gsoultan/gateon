// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gsoultan/gateon/internal/ai"
	"github.com/gsoultan/gateon/internal/alerting"
	"github.com/gsoultan/gateon/internal/audit"
	"github.com/gsoultan/gateon/internal/audit/syslogsink"
	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/config/storedsecret"
	"github.com/gsoultan/gateon/internal/db"
	"github.com/gsoultan/gateon/internal/ebpf"
	"github.com/gsoultan/gateon/internal/inits"
	"github.com/gsoultan/gateon/internal/install"
	"github.com/gsoultan/gateon/internal/k8s"
	"github.com/gsoultan/gateon/internal/logger"
	wafmw "github.com/gsoultan/gateon/internal/middleware/security/waf"
	"github.com/gsoultan/gateon/internal/phantom"
	"github.com/gsoultan/gateon/internal/redis"
	"github.com/gsoultan/gateon/internal/repositories/stores"
	"github.com/gsoultan/gateon/internal/request"
	"github.com/gsoultan/gateon/internal/resource"
	"github.com/gsoultan/gateon/internal/security"
	"github.com/gsoultan/gateon/internal/security/mitigation"
	"github.com/gsoultan/gateon/internal/security/reputation"
	"github.com/gsoultan/gateon/internal/security/waf"
	"github.com/gsoultan/gateon/internal/security/waf/advisory"
	"github.com/gsoultan/gateon/internal/security/waf/corpus"
	"github.com/gsoultan/gateon/internal/security/waf/features"
	"github.com/gsoultan/gateon/internal/security/wardeon/blocklist"
	"github.com/gsoultan/gateon/internal/selfupdate/helper"
	"github.com/gsoultan/gateon/internal/selfupdate/upgrade"
	"github.com/gsoultan/gateon/internal/server"
	"github.com/gsoultan/gateon/internal/telemetry"
	"github.com/gsoultan/gateon/internal/telemetry/threatarchive"
	"github.com/gsoultan/gateon/internal/telemetry/tracearchive"
	"github.com/gsoultan/gateon/internal/tui"
	"github.com/gsoultan/gateon/internal/ui"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	gatewayclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned"
)

func main() {
	uiPath := flag.String("ui-path", "", "Path to UI assets (serves from disk instead of embed)")
	aiModel := flag.String("ai-model", "", "Path to WASM-based AI traffic prediction model")
	buildUI := flag.Bool("build-ui", false, "Build UI assets before starting")
	builtUI := flag.Bool("built-ui", false, "Alias for build-ui")
	flag.Parse()

	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "install":
			if err := install.Install(); err != nil {
				fmt.Fprintf(os.Stderr, "install: %v\n", err)
				os.Exit(1)
			}
			return
		case "uninstall":
			if err := install.Uninstall(); err != nil {
				fmt.Fprintf(os.Stderr, "uninstall: %v\n", err)
				os.Exit(1)
			}
			return
		case "version":
			fmt.Println(version())
			return
		case "upgrade":
			// Install a release, as root, with or without a running gateway
			// (ADR 0087).
			os.Exit(upgradeCLI().Upgrade(context.Background(), os.Args[2:]))
		case "upgrade-helper":
			// What gateon-upgrade.service runs when the gateway asks.
			os.Exit(upgradeCLI().Helper(context.Background(), os.Args[2:]))
		case "admin":
			// Recover a locked-out administrator from the host (ADR 0099).
			os.Exit(adminCLI(os.Args[2:], os.Stdout, os.Stderr))
		case "export-waf-corpus":
			// The embedder's half of `gwaf tune` (ADR 0097): the requests
			// the WAF let through, as the JSON Lines that command reads.
			apiURL, token := tui.TopArgs(os.Args[2:], "http://localhost:"+getPort())
			if err := corpus.Export(context.Background(), apiURL, token, os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "export-waf-corpus: %v\n", err)
				os.Exit(1)
			}
			return
		case "export-waf-features":
			// Labelled rows for a learned model on mimir-server (ADR 0110),
			// built by the same code the advisory worker asks it with.
			os.Exit(features.ExportCLI(os.Args[2:], os.Stdout, os.Stderr))
		case "advisory-worker":
			// The reference worker a gateway asks for a second opinion
			// (ADR 0104). It is its own process, on its own host.
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			code := advisory.WorkerCLI(ctx, os.Args[2:], os.Stderr)
			stop()
			os.Exit(code)
		case "top":
			apiURL, token := tui.TopArgs(os.Args[2:], "http://localhost:"+getPort())
			if err := tui.RunTop(context.Background(), apiURL, token); err != nil {
				fmt.Fprintf(os.Stderr, "top: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	if *buildUI || *builtUI {
		buildUIAssets(uiPath)
	}

	if err := logger.Init(logger.IsProd()); err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize logger: %v\n", err)
		os.Exit(1)
	}
	defer logger.Sync()

	prepareForUpgrades()

	// Apply container-aware runtime tuning (GOMAXPROCS awareness, optional soft
	// memory limit and GC target) before any allocation-heavy subsystem starts.
	tuneRuntime()

	globalReg, globalFile, seeded := initConfigRegistries()
	auth.SetConfigGetter(globalReg)
	authManager := inits.InitGlobalConfig(globalFile, globalReg)
	if authManager != nil {
		defer authManager.Close()
	}
	if seeded {
		inits.AdoptSetUp(globalReg, authManager)
	}

	// otel.service_name, or OTEL_SERVICE_NAME, so instances are distinguishable
	// in a trace backend instead of all reporting as "server".
	// context.Background is correct here rather than lazy: the tracer is set up
	// before signal handling establishes the lifecycle context on purpose, so
	// spans from the rest of startup are captured. There is no context to
	// propagate yet.
	var otelCfg *gateonv1.OtelConfig
	if gc := globalReg.Get(context.Background()); gc != nil {
		otelCfg = gc.Otel
	}
	shutdown, err := telemetry.InitTracer(telemetry.ResolveServiceName(otelCfg, os.Getenv))
	if err == nil {
		defer func() {
			if err := shutdown(context.Background()); err != nil {
				logger.L.LogError("failed to shutdown tracer", "error", err)
			}
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Opt-in runtime profiling (off unless GATEON_PPROF_ADDR is set).
	startPprofServer(ctx)

	initTelemetry(globalReg, ctx)

	// Configure logger with global config if present
	if g := globalReg.Get(ctx); g != nil && g.Log != nil {
		_ = logger.InitWithOptions(g.Log.Level, g.Log.Format, g.Log.Development, logger.IsProd())
	}

	// Initialize WAF rules store
	if gc := globalReg.Get(ctx); gc != nil {
		databaseURL := db.AuthDatabaseURL(gc.Auth)
		if err := waf.InitStore(databaseURL); err != nil {
			logger.L.LogError("failed to init waf rules store", "error", err)
		} else {
			waf.GetStore().SetInvalidator(wafmw.WAFCacheInvalidator{})
		}
	}

	// The eBPF subsystem is driven through a Holder: an atomic indirection that
	// every consumer (alerting, the request-path server, the metrics poll loop)
	// references, so the security supervisor can hot-swap the underlying eBPF
	// manager when Ebpf.Enabled toggles — without invalidating any captured
	// pointer or forcing a restart. The supervisor's first reconcile applies the
	// boot-time config (privilege gating, Start, poll loop).
	ebpfHolder := ebpf.GlobalHolder
	// The kernel shun map honours the same exemption as the HTTP and TCP data
	// paths: an allowlisted or loopback address the operator blocked by hand is
	// served everywhere else, so it must not be dropped in the kernel below them
	// (ADR 0035). The predicate reads the live allowlist, so wiring it once here
	// -- before any shun -- keeps it current across config reloads.
	ebpfHolder.SetExemption(mitigation.ExemptFromEnforcement)
	telemetry.SetEbpfManager(&ebpfAdapter{ebpfHolder})
	// Every adaptive rate limit is leased; this is what lifts the ones whose
	// writer stopped renewing them. See ebpf.AdaptiveLimitLease.
	go ebpfHolder.ExpireLeases(ctx, adaptiveLimitSweep)
	var wafUpdater *wafmw.WAFUpdater
	var clamavManager *security.ClamAVManager

	if gc := globalReg.Get(ctx); gc != nil {
		alerting.Init(gc.Alerting, ebpfHolder)
		telemetry.SetAlertingHandler(alerting.HandleThreat)
		databaseURL := db.AuditDatabaseURL(gc.Audit, gc.Auth)
		if err := audit.Init(gc.Audit, databaseURL); err != nil {
			logger.L.LogError("failed to init audit manager", "error", err)
		}
		// Administrator activity alerts, and a copy of the log leaves the host
		// as it is written (ADR 0099). A forwarding address that is set and
		// cannot be used stops the start: running on without the copy the
		// operator configured is the silence it exists to prevent.
		audit.AddSink(alerting.AuditSink)
		if _, err := syslogsink.Start(ctx); err != nil {
			logger.Fatal("audit forwarding is configured and cannot be used", "error", err)
		}

		if gc.Ha != nil && gc.Ha.Enabled {
			// Gossip reputation sync exposes no stop hook, so it stays boot-only.
			if err := telemetry.InitGossip(gc.Ha); err != nil {
				logger.L.LogError("failed to init gossip reputation sync", "error", err)
			}
		}
		wafUpdater = wafmw.NewWAFUpdater(globalReg, ".")
		// The WAF auto-update loop and ClamAV manager lifecycles are managed by the
		// security supervisor below so toggling Waf.AutoUpdateRules / Waf.Clamav
		// takes effect without a restart. The ClamAV manager is always created
		// (even when initially disabled) so it can be reconfigured at runtime; the
		// supervisor's first reconcile applies the boot-time config (cron + auto-install).
		clamavManager = security.NewClamAVManager(gc.GetWaf().GetClamav())
	}

	// Manage hot-reloadable background security subsystems (anomaly detection,
	// HA, WAF rule auto-update). Toggling these in the config now takes
	// effect without a restart. Pass a properly-nil interface when the updater
	// was not created, so the supervisor's nil check works as intended.
	var wafAuto wafAutoUpdater
	if wafUpdater != nil {
		wafAuto = wafUpdater
	}
	var clamavReconf clamavReconfigurer
	if clamavManager != nil {
		clamavReconf = clamavManager
	}
	newSecuritySupervisor(ctx, globalReg, ebpfHolder, wafAuto, clamavReconf).Run()

	// Correlate recorded threats into MITRE-annotated incidents, drive graduated
	// mitigation (reputation degrade -> restrict -> optional eBPF shun), and (when
	// configured via GATEON_SIEM_*) export them to an external SIEM, and send
	// them to a Wardeon hub when the dashboard enables it (ADR 0116).
	startThreatPipeline(ctx, version(), globalReg)

	// Initialize the reputation store if enabled.
	var ipReputation *reputation.IPReputationStore
	if gc := globalReg.Get(ctx); gc != nil && gc.SecurityAdvanced != nil && gc.SecurityAdvanced.IpReputation != nil {
		ipReputation = reputation.NewIPReputationStore(gc.SecurityAdvanced.IpReputation)
		ipReputation.Start(ctx)
		// Every entrypoint and route refuses what the feeds list
		// (identity.AddressBlocked), not only a route whose WAF has its own
		// reputation switch on (ADR 0044).
		reputation.Publish(ipReputation)
	}

	// The data-path engine the listeners and the Diagnostics page consult.
	phantomCore := phantom.NewPhantomCore()

	// Load AI model if provided, or use default.
	var wasmBytes []byte
	if *aiModel != "" {
		var err error
		wasmBytes, err = os.ReadFile(*aiModel)
		if err != nil {
			logger.L.LogError("failed to read AI model file", "path", *aiModel, "error", err)
		} else {
			logger.L.LogInfo("AI traffic predictor initialized from external WASM", "path", *aiModel)
		}
	}

	if len(wasmBytes) == 0 {
		wasmBytes = ai.DefaultModelWasm
		logger.L.LogInfo("AI traffic predictor initialized from built-in default model")
	}

	if len(wasmBytes) > 0 {
		if err := ai.InitGlobalPredictor(ctx, wasmBytes); err != nil {
			logger.L.LogError("failed to initialize AI predictor", "error", err)
		}
	}

	// Initialize Resource Governor for real-time pressure monitoring and protection.
	gov := resource.NewGovernor()
	go gov.Start(ctx)

	port := getPort()

	// Initialize configuration registries. Default to database-backed if a management
	// database is configured; otherwise fall back to file-based registries.
	var routeStore config.RouteStore
	var serviceStore config.ServiceStore
	var epStore config.EntryPointStore
	var mwStore config.MiddlewareStore
	var tlsOptStore config.TLSOptionStore

	if authManager != nil && authManager.DB() != nil {
		dbConn := authManager.DB()
		dialect := authManager.Dialect()
		routeStore = stores.NewDBRouteRegistry(dbConn, dialect)
		serviceStore = stores.NewDBServiceRegistry(dbConn, dialect)
		epStore = stores.NewDBEntryPointRegistry(dbConn, dialect)
		mwStore = stores.NewDBMiddlewareRegistry(dbConn, dialect)
		tlsOptStore = stores.NewDBTLSOptionRegistry(dbConn, dialect)
		logger.L.LogInfo("using database-backed configuration storage")

		// A database-backed store starts out empty, which would silently discard
		// the configuration files supplied by the operator. Import them once.
		seedConfigFromFiles(ctx, dbConfigStores{
			routes:      routeStore,
			services:    serviceStore,
			entryPoints: epStore,
			middlewares: mwStore,
			tlsOptions:  tlsOptStore,
		})
	} else {
		routeStore = config.NewRouteRegistry(getEnvDefault(routesFileEnv, routesFileDefault))
		serviceStore = config.NewServiceRegistry(getEnvDefault(servicesFileEnv, servicesFileDefault))
		epStore = config.NewEntryPointRegistry(getEnvDefault(entryPointsFileEnv, entryPointsFileDefault))
		mwStore = config.NewMiddlewareRegistry(getEnvDefault(middlewaresFileEnv, middlewaresFileDefault))
		tlsOptStore = config.NewTLSOptionRegistry(getEnvDefault(tlsOptionsFileEnv, tlsOptionsFileDefault))
		logger.L.LogInfo("using file-based configuration storage")
	}

	// Lets that hub block addresses here, if the dashboard says so (ADR 0117).
	blocklist.Start(ctx, globalReg, serviceStore)

	s, err := server.NewServer(
		server.WithLogger(logger.Default()),
		server.WithGlobalRegistry(globalReg),
		server.WithIPReputation(ipReputation),
		server.WithAuthManager(authManager),
		server.WithEbpfManager(ebpfHolder),
		server.WithWafUpdater(wafUpdater),
		server.WithClamAVManager(clamavManager),
		server.WithPhantomCore(phantomCore),
		server.WithGovernor(gov),
		server.WithPort(port),
		server.WithVersion(version()),
		server.WithRouteRegistry(routeStore),
		server.WithServiceRegistry(serviceStore),
		server.WithEntryPointRegistry(epStore),
		server.WithMiddlewareRegistry(mwStore),
		server.WithTLSOptionRegistry(tlsOptStore),
		server.WithWafRules(waf.GetStore()),
	)
	if err != nil {
		logger.Fatal("failed to create server", "error", err)
	}
	var redisCfg *gateonv1.RedisConfig
	if gc := globalReg.Get(ctx); gc != nil {
		redisCfg = gc.Redis
	}
	if opts, ok := redis.ResolveOptions(redisCfg, os.Getenv); ok {
		if opts.ClusterIgnoresDB() {
			logger.L.LogWarn("redis.db ignored: Redis Cluster has no SELECT, so every key lives in db 0",
				"configured_db", opts.DB)
		}
		s.RedisClient = redis.NewClient(opts)
		// The password is reported as set or not, never echoed.
		logger.L.LogInfo("redis client initialized",
			"addrs", opts.Addrs, "db", opts.DB, "password_set", opts.Password != "")
	}

	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		startK8sController(ctx, s)
	}

	uiHandler := getUIHandler(*uiPath)
	server.Run(ctx, s, uiHandler)
	// The audit writer stores the system entries still queued before the
	// process ends; nothing stopped it before, and no entry was queued then.
	audit.Stop()
}

func buildUIAssets(uiPath *string) {
	logger.L.LogInfo("building UI assets...")
	cmd := exec.Command("go", "generate", "./internal/ui")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		logger.L.LogError("error building UI", "error", err)
		os.Exit(1)
	}
	logger.L.LogInfo("UI build complete.")
	if *uiPath == "" {
		*uiPath = "internal/ui/dist"
	}
}

func initConfigRegistries() (*config.GlobalRegistry, string, bool) {
	globalFile := getEnvDefault("GLOBAL_CONFIG_FILE", "global.json")
	seeded := applyGlobalConfigSeed(globalFile)

	// A missing global.json is not an error — first run reaches the setup
	// wizard through it — but it must be visible. The zero-value config has the
	// WAF switched off, so an operator who mistyped a path or forgot a mount
	// otherwise gets an unprotected gateway that looks healthy.
	if _, err := os.Stat(globalFile); err != nil {
		logger.L.LogWarn("global config not found; starting on built-in defaults "+
			"(WAF disabled) — set GATEON_CONFIG_DIR or GLOBAL_CONFIG_FILE if this is unintended",
			"path", globalFile, "config_dir", config.ConfigDir())
	}
	reg := config.NewGlobalRegistry(globalFile)
	// A file that is there and cannot be used is not a first run. Going on
	// would serve the built-in defaults -- the WAF off, the management plane
	// open to every address, auth on a fresh local SQLite file with no
	// administrator, which reopens Setup -- while the file on disk says
	// something else entirely. Refusing is noticed in minutes; that was not.
	if err := reg.LoadErr(); err != nil {
		logger.Fatal("global config exists but cannot be used; refusing to start on built-in defaults "+
			"— fix the file named here, or move it aside to run first-time setup",
			"error", err)
	}
	return reg, globalFile, seeded
}

func initTelemetry(globalReg *config.GlobalRegistry, ctx context.Context) {
	// Initialize global GeoIP for background resolution
	dbPath := ""
	asnDBPath := ""
	countryDBPath := ""
	if gc := globalReg.Get(ctx); gc != nil && gc.Geoip != nil {
		dbPath = gc.Geoip.DbPath
		asnDBPath = gc.Geoip.AsnDbPath
		countryDBPath = gc.Geoip.CountryDbPath
	}

	if err := telemetry.InitGeoIP(dbPath); err == nil {
		request.RegisterCountryResolver(&telemetry.GeoIPResolver{})
	} else {
		logger.L.LogWarn("failed to initialize GeoIP background resolver", "error", err)
	}

	// Initialize the optional ASN database so Top Attack Sources can display the
	// autonomous system of attacking IPs. A missing database is not fatal.
	if err := telemetry.InitGeoIPASN(asnDBPath); err != nil {
		logger.L.LogWarn("failed to initialize GeoIP ASN resolver", "error", err)
	}

	// Initialize the optional Country database used as a geolocation fallback.
	if err := telemetry.InitGeoIPCountry(countryDBPath); err != nil {
		logger.L.LogWarn("failed to initialize GeoIP Country resolver", "error", err)
	}

	// Start GeoIP worker
	go telemetry.StartGeoIPWorker(ctx, func() *gateonv1.GlobalConfig {
		return globalReg.Get(ctx)
	})

	// Initialize the persistent telemetry store regardless of whether a global
	// config file exists yet. Without it the store stays nil, GetSystemTrafficHistory
	// returns nothing, and the dashboard's "Traffic/Bandwidth over time" charts fall
	// back to volatile in-session deltas that only span from page load — so they
	// appear to "only show the last hour". When no config is present we resolve the
	// default database (gateon.db, matching AuthDatabaseURL's default) and retention.
	var gc *gateonv1.GlobalConfig
	if globalReg.ConfigFileExists() {
		gc = globalReg.Get(ctx)
	}
	databaseURL := db.AuthDatabaseURL(gc.GetAuth())
	// Default retention follows the active resource profile (minimal=1, standard=7,
	// enterprise=30); explicit config still overrides.
	retention := config.CurrentTierDefaults().RetentionDays
	if gc != nil && gc.Log != nil {
		if gc.Log.AccessLogRetentionDays > 0 {
			retention = int(gc.Log.AccessLogRetentionDays)
		} else if gc.Log.PathStatsRetentionDays > 0 {
			retention = int(gc.Log.PathStatsRetentionDays)
		}
	}
	if err := telemetry.InitPathStatsStore(databaseURL, retention); err != nil {
		logger.L.LogError("failed to init path stats store", "error", err, "database_url", storedsecret.MaskURL(databaseURL))
	}

	// Security threats past their retention go to archive files before their
	// rows are deleted, when log.security_threat_archive_enabled is on.
	telemetry.SetThreatArchiver(threatarchive.New())

	// Copies each closed hour of traces to the trace archive when archiving is
	// enabled, and holds the store's pruning back until the archive has them.
	// It runs whether or not archiving is on, because it also applies the
	// archive's retention and picks up the setting when it changes.
	go tracearchive.Default().Run(ctx)

	// Start background metrics snapshotting
	go telemetry.StartSnapshotLoop(ctx)
}

func startK8sController(ctx context.Context, s *server.Server) {
	config, err := rest.InClusterConfig()
	if err != nil {
		logger.L.LogError("failed to get k8s in-cluster config", "error", err)
		return
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		logger.L.LogError("failed to create k8s clientset", "error", err)
		return
	}
	gwClient, err := gatewayclient.NewForConfig(config)
	if err != nil {
		logger.L.LogError("failed to create gateway clientset", "error", err)
		return
	}
	ctrl := k8s.NewController(ctx, clientset, gwClient, s.RouteStore, s.ServiceStore, os.Getenv("GATEON_K8S_WATCH_NAMESPACE"))
	go ctrl.Run(ctx.Done())
	logger.L.LogInfo("Kubernetes Controller (Ingress + Gateway API) started")
}

func getPort() string {
	if port := os.Getenv("PORT"); port != "" {
		return port
	}
	return "8080"
}

func getUIHandler(uiPath string) http.Handler {
	if uiPath != "" {
		logger.L.LogInfo("serving UI assets from disk", "path", uiPath)
		return ui.StaticHandler(os.DirFS(uiPath), ".")
	}
	return ui.Handler()
}

// getEnvDefault resolves a config file path: an explicit env var wins,
// otherwise the default filename is taken relative to config.ConfigDir().
//
// Resolving through ConfigDir is what makes GATEON_CONFIG_DIR mean something.
// Before this, the per-file env vars were the only lever and each default was a
// bare filename resolved against the process working directory — so a packaged
// install with /etc/gateon/routes.json loaded nothing unless the operator also
// set ROUTES_FILE, and the failure was silent.
func getEnvDefault(key, def string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return filepath.Join(config.ConfigDir(), def)
}

func upgradeCLI() helper.CLI {
	return helper.CLI{Version: version(), In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
}

// prepareForUpgrades does the things an upgrade needs of a starting
// gateway before any store opens (ADR 0087). A gateway the helper is rolling
// back to puts the pre-migration database copy back first: it must not open
// a schema the version it replaced migrated. And every gateway records the
// migrations it runs, so that the helper can tell whether putting an older
// binary back is safe.
func prepareForUpgrades() {
	dirs := upgrade.Dirs{Data: config.DataDir(), State: upgrade.DefaultStateDir}
	if err := upgrade.RestoreIfOrdered(version(), dirs); err != nil {
		logger.Fatal("could not put the database back after a failed upgrade; refusing to start on a schema this version does not know",
			"error", err)
	}
	db.SetMigrationObserver(upgrade.NewRecorder(version(), CompatibleWith, dirs.Data))
	// A PostgreSQL database is dumped before it is migrated (ADR 0105). With
	// the helper waiting, a dump that cannot be taken stops the migration and
	// the helper puts the previous release back; on any other start there is
	// nobody to do that, and the gateway warns and goes on.
	db.RequirePostgresDump(upgrade.Awaited(version(), dirs))
}

// Version is set at build time via -ldflags "-X main.Version=<tag>".
var Version string

// CompatibleWith is the release before this one, set at release time via
// -ldflags "-X main.CompatibleWith=<previous tag>". The release workflow
// starts that release on a database this build has migrated before it
// publishes (ADR 0102), which is what lets the upgrade helper put that
// release back after a migration it cannot undo. Empty in any other build,
// and the helper then does not.
var CompatibleWith string

// adaptiveLimitSweep is how often expired adaptive rate limits are lifted: a
// limit outlives its lease by at most this much.
const adaptiveLimitSweep = 30 * time.Second

func version() string {
	if Version != "" {
		return Version
	}
	if v := os.Getenv("VERSION"); v != "" {
		return v
	}
	return "dev"
}

type ebpfAdapter struct {
	*ebpf.Holder
}

func (a *ebpfAdapter) GetTopIPs(limit int) ([]ebpf.IPStat, error) {
	return a.Holder.GetTopIPs(limit)
}

func (a *ebpfAdapter) ShunIP(ip string) error {
	return a.Holder.ShunIP(ip)
}

func (a *ebpfAdapter) UnshunIP(ip string) error {
	return a.Holder.UnshunIP(ip)
}

func (a *ebpfAdapter) SetAdaptiveRateLimit(ip string, interval time.Duration) error {
	return a.Holder.SetAdaptiveRateLimit(ip, interval)
}
