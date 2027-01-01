// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/gsoultan/gateon/internal/config/storedsecret"
	"github.com/gsoultan/gateon/internal/logger"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"
)

// ConfigChangeFunc is invoked after a successful GlobalConfig update. It
// receives deep clones of the previous and current configuration so listeners
// can diff them safely without racing on the live config.
type ConfigChangeFunc func(oldCfg, newCfg *gateonv1.GlobalConfig)

type GlobalRegistry struct {
	mu        sync.RWMutex
	config    atomic.Pointer[gateonv1.GlobalConfig]
	certIndex atomic.Pointer[map[string]*gateonv1.Certificate] // cert ID -> certificate for O(1) lookup
	path      string
	listeners []ConfigChangeFunc

	// defaults is the shipped configuration as it stood before the file was
	// read, captured once. load() starts from a clone of this rather than from
	// the live config, so a key deleted from the file reverts to its default
	// instead of keeping the value the previous read gave it.
	//
	// Snapshotted rather than rebuilt: the defaults include a per-install
	// proof-of-work secret, and regenerating it on each load would invalidate
	// every challenge in flight.
	defaults *gateonv1.GlobalConfig

	// loadErr is why the file at path exists and did not become the
	// configuration. See LoadErr.
	loadErr error

	// refs maps each secret field that was resolved from a reference ($env:,
	// $vault:, $aws-sm:) to that reference. The live config holds the resolved
	// value; the file and a writer's view hold the reference. Guarded by mu.
	refs map[string]string

	// retired holds the keys of removed features the file was loaded with, by
	// "section.key", so a save writes them back. See keepRetired.
	retired map[string]any
}

var (
	globalInstance atomic.Pointer[GlobalRegistry]
)

func NewGlobalRegistry(path string) *GlobalRegistry {
	reg := &GlobalRegistry{
		path: path,
	}
	initialConfig := &gateonv1.GlobalConfig{
		Tls:       &gateonv1.TlsConfig{},
		Redis:     &gateonv1.RedisConfig{},
		Otel:      &gateonv1.OtelConfig{},
		Log:       &gateonv1.LogConfig{Level: "info", Development: true, Format: "text", PathStatsRetentionDays: 7},
		Auth:      &gateonv1.AuthConfig{},
		Transport: &gateonv1.TransportConfig{},
		Waf: &gateonv1.WafConfig{
			Enabled:       false,
			ParanoiaLevel: 1,
			Clamav: &gateonv1.ClamavConfig{
				InstallationMode: gateonv1.ClamavConfig_INSTALLATION_MODE_DOCKER,
				AutoInstall:      false,
				DockerImage:      "clamav/clamav:latest",
				FullScanSchedule: "0 2 * * *", // Daily at 2 AM
				LowResourceMode:  true,
				ClamavAddr:       "tcp://localhost:3310",
			},
		},
		Ha:               &gateonv1.HaConfig{},
		AnomalyDetection: &gateonv1.AnomalyDetectionConfig{Sensitivity: 0.5, CheckIntervalSeconds: 60},
		Ebpf:             &gateonv1.EbpfConfig{},
		Management: &gateonv1.ManagementConfig{
			Bind:       "0.0.0.0",
			Port:       "8080",
			AllowedIps: []string{"0.0.0.0/0", "::/0"},
		},
		Geoip: &gateonv1.GeoIPConfig{
			Enabled:            true,
			AutoUpdate:         true,
			UpdateIntervalDays: 30,
		},
		Debugger: &gateonv1.DebuggerConfig{
			Enabled:     false,
			MaxBodySize: 1024 * 64, // 64KB
		},
		SecurityAdvanced: &gateonv1.SecurityAdvancedConfig{
			Deception:  &gateonv1.DeceptionConfig{},
			Tarpit:     &gateonv1.TarpitConfig{},
			Entropy:    &gateonv1.EntropyConfig{},
			Behavioral: &gateonv1.BehavioralConfig{},
			// Generated per install, never a literal. A shipped constant here
			// is a published HMAC key: the proof-of-work challenge and its
			// solution are both derived from this secret, so anyone reading
			// the repository could mint valid solutions and walk straight
			// through the bot challenge while the operator believed it was
			// holding. See DefaultPowSecret for the guard that keeps the old
			// value from being reintroduced through a config file.
			Pow:          &gateonv1.PowConfig{Secret: GenerateRandomSecret(32)},
			IpReputation: &gateonv1.IPReputationConfig{},
		},
		Alerting: &gateonv1.AlertingConfig{},
		Audit:    &gateonv1.AuditConfig{},
		Profile:  "standard",
	}
	applyIdentityDefaults(initialConfig)
	reg.defaults = proto.Clone(initialConfig).(*gateonv1.GlobalConfig)
	idx := make(map[string]*gateonv1.Certificate)
	reg.certIndex.Store(&idx)

	reg.useDefaults()
	reg.load()
	globalInstance.Store(reg)
	return reg
}

func GetGlobalConfig() *gateonv1.GlobalConfig {
	reg := globalInstance.Load()
	if reg == nil {
		return nil
	}
	return reg.config.Load()
}

func (r *GlobalRegistry) load() {
	r.mu.Lock()
	defer r.mu.Unlock()

	data, err := os.ReadFile(r.path)
	if err != nil {
		if !os.IsNotExist(err) {
			r.loadErr = fmt.Errorf("read %s: %w", r.path, err)
			logger.L.LogError("failed to read global config file", "error", err, "path", r.path)
		}
		return
	}

	// Start from the shipped defaults, not from the config currently loaded.
	//
	// Unmarshalling into the live config merges, so any key absent from the
	// file keeps whatever the previous read put there -- and a setting deleted
	// from global.json therefore stays in force. Nothing exercises that today
	// because load() is called once, from the constructor: there is no file
	// watcher, no SIGHUP handler and no reload endpoint, and fsnotify is not
	// even a dependency. This is behaviour-identical now and correct if that
	// ever changes, which is the cheaper order to do it in.
	var cfg *gateonv1.GlobalConfig
	if r.defaults != nil {
		cfg = proto.Clone(r.defaults).(*gateonv1.GlobalConfig)
	} else {
		cfg = &gateonv1.GlobalConfig{}
	}

	if strings.HasSuffix(r.path, ".yaml") || strings.HasSuffix(r.path, ".yml") {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			r.loadErr = fmt.Errorf("parse %s: %w", r.path, err)
			logger.L.LogError("failed to unmarshal global config yaml", "error", err, "path", r.path)
			return
		}
	} else {
		if err := json.Unmarshal(data, cfg); err != nil {
			r.loadErr = fmt.Errorf("parse %s: %w", r.path, err)
			logger.L.LogError("failed to unmarshal global config json", "error", err, "path", r.path)
			return
		}
	}
	warnRetiredKeys(r.path, data)
	r.retired = retiredValuesIn(data, isYAMLPath(r.path))
	storedsecret.AssignIDs(cfg)
	refs := secretReferences(cfg)
	if err := decryptSensitiveFields(cfg); err != nil {
		r.loadErr = fmt.Errorf("resolve secrets in %s: %w", r.path, err)
		logger.L.LogError("global config holds a secret that cannot be read", "error", err, "path", r.path)
		return
	}
	warnIdentityOverridden(refs, cfg)
	r.refs = refs
	r.config.Store(cfg)
	r.rebuildCertIndexLocked()
	logger.L.LogInfo("loaded global config", "path", r.path)
}

// useDefaults puts the shipped defaults in force, with the identity references
// applyIdentityDefaults put there resolved: what a gateway with no global.json
// yet runs on, and what first-run setup then saves.
func (r *GlobalRegistry) useDefaults() {
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg := proto.Clone(r.defaults).(*gateonv1.GlobalConfig)
	refs := secretReferences(cfg)
	// Only variables that are set become references, so this does not fail on
	// an unset one.
	if err := decryptSensitiveFields(cfg); err != nil {
		logger.L.LogError("an identity secret named in the environment could not be read", "error", err)
	}
	r.refs = refs
	r.config.Store(cfg)
}

func (r *GlobalRegistry) rebuildCertIndexLocked() {
	cfg := r.config.Load()
	idx := make(map[string]*gateonv1.Certificate)
	if cfg != nil && cfg.Tls != nil {
		for _, c := range cfg.Tls.Certificates {
			idx[c.Id] = c
		}
	}
	r.certIndex.Store(&idx)
}

// LoadErr reports why the global config file exists and was not loaded -- it
// could not be read, or could not be parsed -- or nil when it was loaded or does
// not exist. An absent file is the first run, which reaches the setup wizard
// through it; a present one that failed is not, and the registry is then
// serving the built-in defaults: the WAF off, the management plane open to
// every address, no auth database. Startup refuses on it rather than run a
// configuration nobody chose while the file on disk says otherwise.
func (r *GlobalRegistry) LoadErr() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.loadErr
}

func (r *GlobalRegistry) saveLocked() error {
	// The file holds the operator's configuration, and the registry holds the
	// defaults it fell back to. Writing would replace the one with the other --
	// which the startup bootstrap did, filling in the auth block it found
	// missing -- so that correcting the typo afterwards had nothing left to
	// correct. Nothing is written over a file that was never read.
	if r.loadErr != nil {
		return fmt.Errorf("refusing to overwrite a global config that failed to load: %w", r.loadErr)
	}
	cfg := r.config.Load()
	if cfg == nil {
		return nil
	}
	conf := proto.Clone(cfg).(*gateonv1.GlobalConfig)
	encryptSensitiveFields(conf)
	applySecretReferences(conf, r.refs)

	var data []byte
	var err error
	if strings.HasSuffix(r.path, ".yaml") || strings.HasSuffix(r.path, ".yml") {
		data, err = yaml.Marshal(conf)
	} else {
		data, err = json.MarshalIndent(conf, "", "  ")
	}
	if err != nil {
		return fmt.Errorf("marshal global config: %w", err)
	}
	if data, err = keepRetired(data, isYAMLPath(r.path), r.retired); err != nil {
		return fmt.Errorf("keep retired settings in global config: %w", err)
	}
	if err := os.WriteFile(r.path, data, 0o600); err != nil {
		return fmt.Errorf("write global config file: %w", err)
	}
	return nil
}

// decryptSensitiveFields decrypts and resolves the secret fields in place. A
// field that cannot be -- ciphertext without its key, a reference nothing can
// resolve -- is an error rather than the unusable value it holds: an
// unresolved database_url used to open a SQLite file named after the
// reference, and an unresolved PASETO secret signed sessions with it.
func decryptSensitiveFields(c *gateonv1.GlobalConfig) error {
	if c == nil {
		return nil
	}
	var errs []error
	resolve := func(field string, v *string) {
		if *v == "" {
			return
		}
		out, err := ResolveSecretStrict(*v)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", field, err))
			return
		}
		*v = out
	}
	if c.Auth != nil {
		resolve("auth.paseto_secret", &c.Auth.PasetoSecret)
		resolve("auth.database_url", &c.Auth.DatabaseUrl)
		if c.Auth.DatabaseConfig != nil {
			resolve("auth.database_config.password", &c.Auth.DatabaseConfig.Password)
		}
	}
	if c.Geoip != nil {
		resolve("geoip.maxmind_license_key", &c.Geoip.MaxmindLicenseKey)
	}
	if c.Audit != nil {
		resolve("audit.signature_key", &c.Audit.SignatureKey)
	}
	if c.Cloudflare != nil {
		resolve("cloudflare.api_token", &c.Cloudflare.ApiToken)
	}
	if c.Wardeon != nil {
		resolve("wardeon.token", &c.Wardeon.Token)
	}
	if c.SecurityAdvanced != nil && c.SecurityAdvanced.Pow != nil {
		resolve("security_advanced.pow.secret", &c.SecurityAdvanced.Pow.Secret)
		// Older installs persisted the shipped literal into global.json before
		// the default became per-install. Re-key them on load rather than
		// leaving a published HMAC key in service; an operator who never
		// touched the field should not stay exploitable because of when they
		// installed.
		if IsPlaceholderPowSecret(c.SecurityAdvanced.Pow.Secret) {
			c.SecurityAdvanced.Pow.Secret = GenerateRandomSecret(32)
			logger.L.LogWarn("proof-of-work secret was the shipped placeholder; generated a new one",
				"action", "rotated", "reason", "placeholder_secret")
		}
	}
	return errors.Join(errs...)
}

// DefaultPowSecret is the literal that shipped as the proof-of-work secret
// before it was generated per install. It is kept only so it can be recognised
// and rejected.
const DefaultPowSecret = "changeme"

// IsPlaceholderPowSecret reports whether s is unusable as a proof-of-work HMAC
// key: empty, or a known-published placeholder. A challenge keyed on either is
// forgeable by anyone, which makes the bot challenge worse than absent — it
// reports "protected" while admitting every attacker who bothered to look.
func IsPlaceholderPowSecret(s string) bool {
	t := strings.TrimSpace(s)
	return t == "" || strings.EqualFold(t, DefaultPowSecret)
}

func encryptSensitiveFields(c *gateonv1.GlobalConfig) {
	if c == nil {
		return
	}
	if c.Auth != nil {
		c.Auth.PasetoSecret = EncryptIfKeySet(c.Auth.PasetoSecret)
		c.Auth.DatabaseUrl = EncryptIfKeySet(c.Auth.DatabaseUrl)
		if c.Auth.DatabaseConfig != nil && c.Auth.DatabaseConfig.Password != "" {
			c.Auth.DatabaseConfig.Password = EncryptIfKeySet(c.Auth.DatabaseConfig.Password)
		}
	}
	if c.Geoip != nil {
		c.Geoip.MaxmindLicenseKey = EncryptIfKeySet(c.Geoip.MaxmindLicenseKey)
	}
	if c.Cloudflare != nil {
		c.Cloudflare.ApiToken = EncryptIfKeySet(c.Cloudflare.ApiToken)
	}
	if c.Wardeon != nil {
		c.Wardeon.Token = EncryptIfKeySet(c.Wardeon.Token)
	}
	if c.SecurityAdvanced != nil && c.SecurityAdvanced.Pow != nil {
		c.SecurityAdvanced.Pow.Secret = EncryptIfKeySet(c.SecurityAdvanced.Pow.Secret)
	}
}

func (r *GlobalRegistry) Get(ctx context.Context) *gateonv1.GlobalConfig {
	return r.config.Load()
}

func (r *GlobalRegistry) GetCertificate(id string) (*gateonv1.Certificate, bool) {
	idxPtr := r.certIndex.Load()
	if idxPtr == nil {
		return nil, false
	}
	c, ok := (*idxPtr)[id]
	return c, ok
}

// Subscribe registers a listener that is notified after every successful
// configuration update. Listeners are invoked synchronously (in registration
// order) with clones of the old and new config, so they must not block for long
// or call back into Update. Safe for concurrent use.
func (r *GlobalRegistry) Subscribe(fn ConfigChangeFunc) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.listeners = append(r.listeners, fn)
}

func (r *GlobalRegistry) Update(ctx context.Context, conf *gateonv1.GlobalConfig) error {
	// The API restores a kept secret before it gets here; anything still
	// holding the placeholder came by a path that did not, and storing it
	// would replace a credential with a published string. See ADR 0028.
	if held := storedsecret.Held(conf); len(held) > 0 {
		return fmt.Errorf("%w: %s", storedsecret.ErrPlaceholderStored, strings.Join(held, ", "))
	}
	storedsecret.AssignIDs(conf)
	r.mu.Lock()
	oldCfg := r.config.Load()
	refs, err := r.adoptSecretsLocked(conf, oldCfg)
	if err != nil {
		r.mu.Unlock()
		return err
	}
	oldRefs := r.refs
	r.refs = refs
	r.config.Store(conf)
	r.rebuildCertIndexLocked()
	if err := r.saveLocked(); err != nil {
		r.refs = oldRefs
		r.config.Store(oldCfg)
		r.rebuildCertIndexLocked()
		r.mu.Unlock()
		return err
	}
	listeners := make([]ConfigChangeFunc, len(r.listeners))
	copy(listeners, r.listeners)
	r.mu.Unlock()

	r.notify(listeners, oldCfg, conf)
	return nil
}

// notify invokes listeners outside the registry lock with defensive clones so a
// misbehaving listener can neither deadlock the registry nor mutate live state.
func (r *GlobalRegistry) notify(listeners []ConfigChangeFunc, oldCfg, newCfg *gateonv1.GlobalConfig) {
	if len(listeners) == 0 {
		return
	}
	oldClone := cloneConfig(oldCfg)
	for _, fn := range listeners {
		fn(oldClone, cloneConfig(newCfg))
	}
}

func cloneConfig(c *gateonv1.GlobalConfig) *gateonv1.GlobalConfig {
	if c == nil {
		return nil
	}
	return proto.Clone(c).(*gateonv1.GlobalConfig)
}

// ConfigFileExists returns true if the global config file exists on disk.
// Used to detect first run (no global.json).
func (r *GlobalRegistry) ConfigFileExists() bool {
	_, err := os.Stat(r.path)
	return err == nil
}

// EffectiveTrustCloudflare returns true if Cloudflare headers should be trusted,
// checking the global configuration first and falling back to the environment variable.
// trustCloudflareFromEnv resolves the environment fallback once.
//
// It used to run on every call: TrimSpace + ToLower on a getenv, which allocates.
// EffectiveTrustCloudflare is on the request path — the metrics middleware and
// the reputation identity both ask for it per request — and the fallback is
// taken on any deployment that has not written a WAF config, which includes
// every fresh install. An environment variable cannot change under a running
// process, so reading it more than once was only ever a cost.
var trustCloudflareFromEnv = sync.OnceValue(func() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("GATEON_TRUST_CLOUDFLARE_HEADERS")))
	return v == "true" || v == "1" || v == "yes"
})

// EffectiveTrustCloudflare reports whether CF-Connecting-IP is trusted when a
// request arrives from Cloudflare's own addresses. See TrustCloudflare.
func EffectiveTrustCloudflare() bool {
	return TrustCloudflare(GetGlobalConfig().GetWaf())
}

// TrustCloudflare reports whether GATEON_TRUST_CLOUDFLARE_HEADERS or the WAF
// config turns Cloudflare trust on; either is enough. The variable used to be
// read only when the global config had no WAF section, which NewGlobalRegistry
// always creates, so the setting the README and the Cloudflare Tunnel guide
// prescribe did nothing and every client looked like a Cloudflare edge address.
// Trust never extends past Cloudflare's published ranges and the configured
// trusted proxies (request.IsTrusted), so a client reaching the gateway
// directly cannot use the header to choose its own address.
func TrustCloudflare(w *gateonv1.WafConfig) bool {
	return trustCloudflareFromEnv() || w.GetTrustCloudflareHeaders()
}

// secretField is one global-config field that may hold a secret. ptr finds it
// in a config, or returns nil when its section is absent.
//
// identityEnv, when set, names the environment variable that supplies the
// field by default (ADR 0056). These are the secrets a gateway generates for
// itself -- the key that signs its sessions and encrypts its second factors,
// the key that chains its audit log, the key behind its proof-of-work
// challenges -- and so the ones that made two replicas of one gateway two
// gateways: each generated its own, a session from one was refused by the
// other, a second factor enrolled on one could not be read on the other, and
// with no persistent volume every restart was a new gateway.
type secretField struct {
	name        string
	identityEnv string
	ptr         func(*gateonv1.GlobalConfig) *string
}

var secretFields = []secretField{
	{"auth.paseto_secret", SessionKeyEnv, func(c *gateonv1.GlobalConfig) *string {
		if c.GetAuth() == nil {
			return nil
		}
		return &c.Auth.PasetoSecret
	}},
	{"auth.database_url", "", func(c *gateonv1.GlobalConfig) *string {
		if c.GetAuth() == nil {
			return nil
		}
		return &c.Auth.DatabaseUrl
	}},
	{"auth.database_config.password", "", func(c *gateonv1.GlobalConfig) *string {
		if c.GetAuth().GetDatabaseConfig() == nil {
			return nil
		}
		return &c.Auth.DatabaseConfig.Password
	}},
	{"geoip.maxmind_license_key", "", func(c *gateonv1.GlobalConfig) *string {
		if c.GetGeoip() == nil {
			return nil
		}
		return &c.Geoip.MaxmindLicenseKey
	}},
	{"cloudflare.api_token", "", func(c *gateonv1.GlobalConfig) *string {
		if c.GetCloudflare() == nil {
			return nil
		}
		return &c.Cloudflare.ApiToken
	}},
	{"wardeon.token", "", func(c *gateonv1.GlobalConfig) *string {
		if c.GetWardeon() == nil {
			return nil
		}
		return &c.Wardeon.Token
	}},
	{"ai.api_key", "", func(c *gateonv1.GlobalConfig) *string {
		if c.GetAi() == nil {
			return nil
		}
		return &c.Ai.ApiKey
	}},
	{"audit.signature_key", AuditSignatureKeyEnv, func(c *gateonv1.GlobalConfig) *string {
		if c.GetAudit() == nil {
			return nil
		}
		return &c.Audit.SignatureKey
	}},
	{"security_advanced.pow.secret", PowSecretEnv, func(c *gateonv1.GlobalConfig) *string {
		if c.GetSecurityAdvanced().GetPow() == nil {
			return nil
		}
		return &c.SecurityAdvanced.Pow.Secret
	}},
}

// The variables that supply a gateway's identity secrets. Replicas of one
// gateway, and one gateway across restarts on a fresh volume, are one gateway
// only when these hold the same values (ADR 0056).
const (
	SessionKeyEnv        = "GATEON_SESSION_KEY"
	AuditSignatureKeyEnv = "GATEON_AUDIT_SIGNATURE_KEY"
	PowSecretEnv         = "GATEON_POW_SECRET" // #nosec G101 -- the name of a variable, not its value
)

// applyIdentityDefaults makes each identity secret whose variable is set a
// reference to that variable in the shipped defaults. A global.json that names
// its own value still wins -- an existing install keeps the keys its sessions,
// second factors and audit chain were made with -- and one that names none,
// which is a fresh install and every start on a fresh volume, runs on the
// environment's. Being a reference, it is what setup and every later save
// write back, never the value.
func applyIdentityDefaults(c *gateonv1.GlobalConfig) {
	for _, f := range secretFields {
		if f.identityEnv == "" || os.Getenv(f.identityEnv) == "" {
			continue
		}
		if p := f.ptr(c); p != nil {
			*p = "$env:" + f.identityEnv
		}
	}
}

// identityOverrides names each identity variable that is set while the loaded
// config, with its references in refs, uses a different value for its field.
func identityOverrides(refs map[string]string, c *gateonv1.GlobalConfig) []string {
	var out []string
	for _, f := range secretFields {
		v := os.Getenv(f.identityEnv)
		if f.identityEnv == "" || v == "" || refs[f.name] == "$env:"+f.identityEnv {
			continue
		}
		if p := f.ptr(c); p != nil && *p != v {
			out = append(out, f.identityEnv+" ("+f.name+")")
		}
	}
	return out
}

// warnIdentityOverridden says when global.json keeps a gateway from using the
// identity its environment supplies: replicas, and restarts on a fresh volume,
// that start from the environment would not share it.
// retiredGlobalSections maps a top-level section of the global config to the
// keys under it that belonged to a feature since removed, with the ADR that
// removed it. The proto reserves each name, so the decoders skip it; this is
// what keeps that from happening without a word, and what keeps the key in
// the file across a save so the previous version still finds it after a
// rollback.
var retiredGlobalSections = map[string]map[string]string{
	"management": {"gitops": "0098"},
}

// isYAMLPath reports whether the global config at path is YAML.
func isYAMLPath(path string) bool {
	return strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml")
}

// decodeLoose decodes data into a generic document, keeping JSON numbers as
// written so that re-encoding one does not round it through a float.
func decodeLoose(data []byte, isYAML bool) (map[string]any, error) {
	var doc map[string]any
	if isYAML {
		return doc, yaml.Unmarshal(data, &doc)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return doc, dec.Decode(&doc)
}

// retiredValuesIn returns the retired keys a global config file still
// carries, as "section.key", with the value each holds. A file it cannot
// parse holds none: load reports that failure on its own.
func retiredValuesIn(data []byte, isYAML bool) map[string]any {
	doc, err := decodeLoose(data, isYAML)
	if err != nil {
		return nil
	}
	found := map[string]any{}
	for section, keys := range retiredGlobalSections {
		body, ok := doc[section].(map[string]any)
		if !ok {
			continue
		}
		for key := range keys {
			if v, ok := body[key]; ok {
				found[section+"."+key] = v
			}
		}
	}
	return found
}

// retiredKeysIn names the retired keys a global config file still carries,
// sorted.
func retiredKeysIn(data []byte, isYAML bool) []string {
	return slices.Sorted(maps.Keys(retiredValuesIn(data, isYAML)))
}

// keepRetired writes the retired values the file was loaded with back into
// data, the file about to be written. The previous version still reads them:
// dropping one on a save would mean that rolling back after any change made
// from the dashboard came up without a setting the operator had, with nothing
// saying so. Nothing in this version acts on them.
func keepRetired(data []byte, isYAML bool, kept map[string]any) ([]byte, error) {
	if len(kept) == 0 {
		return data, nil
	}
	doc, err := decodeLoose(data, isYAML)
	if err != nil {
		return nil, err
	}
	for k, v := range kept {
		section, key, _ := strings.Cut(k, ".")
		body, ok := doc[section].(map[string]any)
		if !ok {
			body = map[string]any{}
			doc[section] = body
		}
		body[key] = v
	}
	if isYAML {
		return yaml.Marshal(doc)
	}
	return json.MarshalIndent(doc, "", "  ")
}

// warnRetiredKeys logs each retired key the file at path still carries. GitOps
// was removed (doc/adr/0098); a global.json written before then can still hold
// an enabled management.gitops block, and an operator reading it would expect
// it to sync. It does not, and the gateway says so instead of starting quietly.
func warnRetiredKeys(path string, data []byte) {
	for _, k := range retiredKeysIn(data, isYAMLPath(path)) {
		section, key, _ := strings.Cut(k, ".")
		logger.L.LogWarn("the global config carries a setting for a feature that was removed; nothing acts on it. "+
			"It is kept in the file so an earlier version still has it after a rollback; delete it once "+
			"you no longer need that", "setting", k, "adr", "doc/adr/"+retiredGlobalSections[section][key], "path", path)
	}
}

func warnIdentityOverridden(refs map[string]string, c *gateonv1.GlobalConfig) {
	if over := identityOverrides(refs, c); len(over) > 0 {
		logger.L.LogWarn("global.json names its own value for an identity secret the environment also sets, and "+
			"global.json's is the one used. Set the field to the $env: reference to use the environment's "+
			"(see doc/adr/0056)", "variables", strings.Join(over, ", "))
	}
}

// secretReferences returns the secret fields of c that hold a reference.
func secretReferences(c *gateonv1.GlobalConfig) map[string]string {
	refs := map[string]string{}
	for _, f := range secretFields {
		if p := f.ptr(c); p != nil && IsSecretReference(*p) {
			refs[f.name] = *p
		}
	}
	return refs
}

// applySecretReferences writes each reference back over its field in c.
func applySecretReferences(c *gateonv1.GlobalConfig, refs map[string]string) {
	for _, f := range secretFields {
		if ref, ok := refs[f.name]; ok {
			if p := f.ptr(c); p != nil {
				*p = ref
			}
		}
	}
}

// adoptSecretsLocked resolves the secret references an update carries, in
// place, and returns which fields came from references. A field holding
// exactly the value the live config resolved from a reference keeps that
// reference: that is what a client that read the resolved config sends back,
// and what KeepOmittedSections copies into an update from the live config.
//
// Update used to store the body as it came. The Settings page read the
// resolved secrets and saved them back, so after one unrelated change
// global.json carried the database password and the signing key in place of
// their $env: references -- and a reference sent back as it was read became the
// live secret verbatim.
func (r *GlobalRegistry) adoptSecretsLocked(conf, live *gateonv1.GlobalConfig) (map[string]string, error) {
	refs := map[string]string{}
	var errs []error
	for _, f := range secretFields {
		p := f.ptr(conf)
		if p == nil || *p == "" {
			continue
		}
		switch {
		case IsSecretReference(*p):
			resolved, err := ResolveSecretStrict(*p)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", f.name, err))
				continue
			}
			refs[f.name] = *p
			*p = resolved
		case r.refs[f.name] != "" && live != nil && f.ptr(live) != nil && *f.ptr(live) == *p:
			refs[f.name] = r.refs[f.name]
		}
	}
	return refs, errors.Join(errs...)
}

// WithSecretReferences returns c with every secret that was resolved from a
// reference shown as that reference, which is what a caller who may write the
// config should read and send back. c itself is never modified.
func (r *GlobalRegistry) WithSecretReferences(c *gateonv1.GlobalConfig) *gateonv1.GlobalConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if c == nil || len(r.refs) == 0 {
		return c
	}
	out := proto.Clone(c).(*gateonv1.GlobalConfig)
	applySecretReferences(out, r.refs)
	return out
}

// WithSecretReferences returns c as store would show it to a writer: secrets
// that came from references shown as the references. A store that does not
// track references returns c unchanged.
func WithSecretReferences(store GlobalConfigStore, c *gateonv1.GlobalConfig) *gateonv1.GlobalConfig {
	if sr, ok := store.(interface {
		WithSecretReferences(*gateonv1.GlobalConfig) *gateonv1.GlobalConfig
	}); ok {
		return sr.WithSecretReferences(c)
	}
	return c
}
