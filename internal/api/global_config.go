// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gsoultan/gateon/internal/security/wardeon"

	"github.com/gsoultan/gateon/internal/ai/llm"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/gsoultan/gateon/internal/alerting"
	"github.com/gsoultan/gateon/internal/audit"
	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/authz/globalbound"
	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/config/storedsecret"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/gsoultan/gateon/internal/middleware/security"
	wafmw "github.com/gsoultan/gateon/internal/middleware/security/waf"
	hostsecurity "github.com/gsoultan/gateon/internal/security"
	"github.com/gsoultan/gateon/internal/security/aiagent"
	"github.com/gsoultan/gateon/internal/security/reputation"
	"github.com/gsoultan/gateon/internal/selfupdate"
	"github.com/gsoultan/gateon/internal/selfupdate/upgrade"
	"github.com/gsoultan/gateon/internal/telemetry"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

func (s *ApiService) GetGlobalConfig(ctx context.Context, _ *gateonv1.GetGlobalConfigRequest) (*gateonv1.GetGlobalConfigResponse, error) {
	if s.Globals == nil {
		return &gateonv1.GetGlobalConfigResponse{Config: &gateonv1.GlobalConfig{}}, nil
	}
	conf := GlobalConfigView(s.Globals, s.Globals.Get(ctx), callerMayWrite(ctx, auth.ResourceGlobal))
	return &gateonv1.GetGlobalConfigResponse{Config: conf}, nil
}

// GlobalConfigView is gc as the management API hands it to a caller, over
// every transport: GET /v1/global and GetGlobalConfig over Connect and gRPC.
//
// No caller receives a stored credential. One who may write the configuration
// reads each as storedsecret.Sentinel -- or as its reference, when it was
// configured as one, so that saving stores the reference back -- and sends the
// sentinel back to keep it; one who may not reads "". Writers used to receive
// every value: the PASETO key that signs sessions, the audit chain's HMAC key,
// the database and Redis passwords and every third-party token. One stolen
// administrator session or one script in the dashboard was then a key to
// mint sessions for any account, which outlived the session, the password
// and a sign-out. See ADR 0028.
//
// gc is never modified; the registry hands out its live config.
func GlobalConfigView(store config.GlobalConfigStore, gc *gateonv1.GlobalConfig, mayWrite bool) *gateonv1.GlobalConfig {
	if gc == nil {
		return nil
	}
	if !mayWrite {
		return RedactGlobalSecrets(gc)
	}
	out := cloneGlobalConfig(config.WithSecretReferences(store, gc))
	storedsecret.Mask(out)
	return out
}

func cloneGlobalConfig(gc *gateonv1.GlobalConfig) *gateonv1.GlobalConfig {
	out, ok := proto.Clone(gc).(*gateonv1.GlobalConfig)
	if !ok || out == nil {
		return &gateonv1.GlobalConfig{}
	}
	return out
}

// callerMayWrite reports whether the caller in ctx holds ActionWrite on
// resource. No claims value at all means PasetoAuth never ran, i.e. auth is
// disabled, which every other check on this service and handlers.RequirePermission
// treat as permitted. A claims value that cannot be read establishes nothing
// and is treated as no permission -- never as "there is nobody to check".
func callerMayWrite(ctx context.Context, resource auth.Resource) bool {
	claims, present := callerClaims(ctx)
	if !present {
		return true
	}
	if claims == nil {
		return false
	}
	return auth.Allowed(ctx, claims.Role, auth.ActionWrite, resource)
}

// RedactGlobalSecrets returns a copy of gc with every credential blanked: what
// a caller who may not write the global configuration reads.
//
// The viewer role -- read-only by definition -- holds ActionRead on
// ResourceGlobal so the dashboard can render settings, and that read used to
// return the PASETO session key, the audit chain's HMAC signing key, the
// database and Redis passwords and every third-party API token verbatim. The
// fields are storedsecret's table, the one the writer's view masks and a save
// restores, so the three cannot disagree about what a credential is.
//
// The copy is what makes this safe on the live config: the registry hands
// out its stored pointer, and blanking fields on that would erase the secrets
// from the running gateway.
func RedactGlobalSecrets(gc *gateonv1.GlobalConfig) *gateonv1.GlobalConfig {
	if gc == nil {
		return nil
	}
	out := cloneGlobalConfig(gc)
	storedsecret.Blank(out)
	return out
}

// KeepOmittedSections gives every top-level section an update leaves out the
// value already stored, so an update changes what it carries and nothing else.
//
// Both transports used to store the request as the whole configuration. A body
// carrying one section -- `{"waf": {...}}`, which is what doc/waf-origins.md
// shows, and what the certificate pages send when their initial read failed --
// therefore deleted every other one: the auth block with its database settings
// and session key, the management allowlist, every certificate. Nothing failed
// at the time. On the next start the bootstrap found no auth database, pointed
// auth at a fresh local SQLite file with no administrator -- reopening Setup,
// which is served before authentication -- and the management plane came back
// on its default of every interface and every address.
//
// Absence is only readable for message fields, which proto3 tracks, and every
// top-level field is one except profile, whose empty value is not a choice the
// dashboard can make (it always sends a named tier). A section that is present
// replaces the stored one outright, empty or not: this merges sections, not the
// fields inside them. Carried sections are clones, because the registry keeps
// the previous config for its change listeners and the update becomes the live
// one; sharing a message between them would let a write to either reach both.
func KeepOmittedSections(update, stored *gateonv1.GlobalConfig) {
	if update == nil || stored == nil {
		return
	}
	u, s := update.ProtoReflect(), stored.ProtoReflect()
	fields := u.Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		if fd.Message() == nil || fd.IsList() || fd.IsMap() || u.Has(fd) || !s.Has(fd) {
			continue
		}
		u.Set(fd, protoreflect.ValueOfMessage(proto.Clone(s.Get(fd).Message().Interface()).ProtoReflect()))
	}
	if update.Profile == "" {
		update.Profile = stored.Profile
	}
}

func (s *ApiService) UpdateGlobalConfig(ctx context.Context, req *gateonv1.UpdateGlobalConfigRequest) (*gateonv1.UpdateGlobalConfigResponse, error) {
	if s.Globals == nil || req == nil || req.Config == nil {
		return &gateonv1.UpdateGlobalConfigResponse{Success: false}, nil
	}
	stored := s.Globals.Get(ctx)
	if err := s.prepareGlobalUpdate(ctx, req.Config, stored); err != nil {
		return &gateonv1.UpdateGlobalConfigResponse{Success: false}, err
	}
	rotated, err := s.rotateSessionKey(req.Config, stored)
	if err != nil {
		return &gateonv1.UpdateGlobalConfigResponse{Success: false}, err
	}

	// If audit signing is enabled with no key -- and none was stored, or
	// Restore would have kept it -- generate one BEFORE persisting, so it is
	// saved to disk and the chain stays verifiable across restarts.
	if a := req.Config.Audit; a != nil && a.SignEntries && a.SignatureKey == "" {
		a.SignatureKey = audit.GenerateSignatureKey()
	}

	recordChange := s.auditRecordSettingsChange(ctx, stored, req.Config)
	s.auditProtectionChanges(ctx, stored, req.Config)
	if err := s.Globals.Update(ctx, req.Config); err != nil {
		if rotated {
			s.restoreSessionKey(stored)
		}
		if recordChange {
			s.logAudit(ctx, "update_failed", "audit_config", "The audit settings change above was not saved")
		}
		return &gateonv1.UpdateGlobalConfigResponse{Success: false}, err
	}
	if !s.appliesOnChange {
		//nolint:contextcheck // IP reputation's Reconfigure starts a feed refresh that outlives this request, on purpose.
		s.applyGlobalConfig(req.Config)
	}
	s.logAudit(ctx, "update", "global_config", "Updated global configuration")

	return &gateonv1.UpdateGlobalConfigResponse{Success: true}, nil
}

// rotateSessionKey puts a new PASETO key in force before the update carrying
// it is stored, and reports whether it did.
//
// A key saved in Settings used to change nothing until the next restart, and
// the restart then ended every session and -- because stored second factors
// are encrypted under the same key -- every 2FA sign-in with them. It now
// takes effect at once and consistently: every session ends, the caller's own
// included, which is what rotating a key that may have leaked is for; and
// auth.Manager re-encrypts the second factors first. A key the gateway could
// not start with (under 32 bytes) is refused before anything changes. See
// ADR 0028.
func (s *ApiService) rotateSessionKey(update, stored *gateonv1.GlobalConfig) (bool, error) {
	next, current := update.GetAuth().GetPasetoSecret(), stored.GetAuth().GetPasetoSecret()
	if next == "" || next == current {
		return false, nil
	}
	resolved, err := config.ResolveSecretStrict(next)
	if err != nil {
		return false, status.Errorf(codes.InvalidArgument, "auth.paseto_secret: %v", err)
	}
	if len(resolved) < 32 {
		return false, status.Errorf(codes.InvalidArgument, "auth.paseto_secret: %v", auth.ErrSessionKeyTooShort)
	}
	if ref := config.WithSecretReferences(s.Globals, stored).GetAuth().GetPasetoSecret(); resolved != current &&
		config.IsSecretReference(ref) {
		return false, status.Errorf(codes.InvalidArgument, "auth.paseto_secret: %v", errSessionKeyByReference)
	}
	if resolved == current || !auth.Available(s.Auth) {
		return false, nil
	}
	if err := s.Auth.UpdateSymmetricKey(resolved); err != nil {
		return false, fmt.Errorf("put the new session key in force: %w", err)
	}
	return true, nil
}

// restoreSessionKey puts the stored key back in force after an update that
// rotated it could not be stored, so the key the gateway signs with stays the
// one it will start with.
func (s *ApiService) restoreSessionKey(stored *gateonv1.GlobalConfig) {
	if err := s.Auth.UpdateSymmetricKey(stored.GetAuth().GetPasetoSecret()); err != nil {
		logger.L.LogError("a new session key could not be saved, and the saved one could not be put back in "+
			"force; restart the gateway to use the saved key", "error", err)
	}
}

// applyGlobalConfig reconfigures the running subsystems a stored update
// touches.
func (s *ApiService) applyGlobalConfig(c *gateonv1.GlobalConfig) {
	if c.Alerting != nil {
		alerting.UpdateConfig(c.Alerting, s.EbpfManager)
	}
	if c.Audit != nil {
		audit.UpdateConfig(c.Audit)
	}
	if c.SecurityAdvanced != nil && c.SecurityAdvanced.IpReputation != nil && s.IPReputation != nil {
		s.IPReputation.Reconfigure(c.SecurityAdvanced.IpReputation)
	}
	if l := c.Log; l != nil {
		telemetry.ConfigureGranularRetention(
			int(l.PathStatsRetentionDays),
			int(l.AccessLogRetentionDays),
			int(l.SecurityThreatRetentionDays),
			int(l.AuditLogRetentionDays),
		)
	}
	if c.Waf != nil {
		wafmw.InvalidateWAFCache()
	}
	if s.Invalidator != nil {
		s.Invalidator.InvalidateRoutes(func(r *gateonv1.Route) bool { return true })
		if c.Tls != nil {
			s.Invalidator.InvalidateTLS()
		}
	}
	s.loadGeoIPDatabases(c.Geoip)
	if s.EbpfManager != nil && c.Ebpf != nil {
		_ = s.EbpfManager.SetPortKnockingSequence(c.Ebpf.KnockingSequence)
	}
}

// globalChangeSource is a global store that reports every change it stores.
type globalChangeSource interface {
	Subscribe(fn config.ConfigChangeFunc)
}

// applyEveryGlobalChange reconfigures the running subsystems on every change
// the store reports, not only on the ones UpdateGlobalConfig makes.
//
// Only UpdateGlobalConfig applied a change. A fix applied from Diagnostics,
// the ClamAV install mode and first-run setup all store through the registry,
// and each left the WAF cache, the route chains, alerting, the audit settings,
// IP reputation and GeoIP as they were: a WAF switched off by one of them kept
// running until something else saved.
func (s *ApiService) applyEveryGlobalChange(store config.GlobalConfigStore) {
	src, ok := store.(globalChangeSource)
	if !ok {
		return
	}
	src.Subscribe(func(oldCfg, newCfg *gateonv1.GlobalConfig) {
		if newCfg == nil {
			return
		}
		s.applyGlobalConfig(newCfg)
		// A release check switched back on, or pointed at another source,
		// answers now rather than at the next daily tick (ADR 0085).
		if s.Updates != nil && !proto.Equal(oldCfg.GetUpdate(), newCfg.GetUpdate()) {
			s.Updates.Kick()
		}
	})
	s.appliesOnChange = true
}

// geoipLoaders open the three GeoIP databases. A field so a test can see which
// were asked for without a MaxMind database on disk.
type geoipLoaders struct {
	city, asn, country func(path string) error
}

var telemetryGeoIP = geoipLoaders{
	city: telemetry.InitGeoIP, asn: telemetry.InitGeoIPASN, country: telemetry.InitGeoIPCountry,
}

// loadGeoIPDatabases opens each database a saved GeoIP config names.
//
// Only the City database was reopened on a save. The ASN and Country paths
// were read once, at start, while the card they are on says it applies when
// saved: a new ASN database showed no ASN in Security Hub until a restart.
func (s *ApiService) loadGeoIPDatabases(g *gateonv1.GeoIPConfig) {
	if g == nil || !g.GetEnabled() {
		return
	}
	l := s.geoip
	if l == nil {
		l = &telemetryGeoIP
	}
	for _, db := range []struct {
		name, path string
		load       func(string) error
	}{
		{"city", g.GetDbPath(), l.city},
		{"asn", g.GetAsnDbPath(), l.asn},
		{"country", g.GetCountryDbPath(), l.country},
	} {
		if db.path == "" {
			continue
		}
		if err := db.load(db.path); err != nil {
			logger.L.LogWarn("a saved GeoIP database could not be opened; the one loaded before stays in use",
				"database", db.name, "path", db.path, "error", err)
		}
	}
}

// prepareGlobalUpdate turns an update into the configuration it proposes and
// decides whether the caller may store it: omitted sections kept, every
// placeholder the caller sent back restored to the stored secret, and then the
// administrator-only rule of ADR 0040 applied to the result. Nothing is in
// force yet when it refuses.
func (s *ApiService) prepareGlobalUpdate(ctx context.Context, update, stored *gateonv1.GlobalConfig) error {
	KeepOmittedSections(update, stored)
	// Every credential the caller read back as the placeholder, and sent back,
	// is the stored one again; one it cannot be is refused, naming it. This is
	// the save path REST, Connect and gRPC share. See ADR 0028.
	if err := storedsecret.Restore(update, stored); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if update.GetSecurityAdvanced().GetTlsBinding().GetEnabled() && !stored.GetSecurityAdvanced().GetTlsBinding().GetEnabled() {
		return status.Error(codes.InvalidArgument, errGlobalTLSBindingRetired.Error())
	}
	// After Restore, so a secret sent back as the placeholder compares equal
	// to the one stored; before the session key is rotated, which would put
	// a refused change in force.
	if err := s.authorizeGlobalSave(ctx, stored, update); err != nil {
		return err
	}
	return validateGlobalSave(stored, update)
}

// validateGlobalSave refuses a global config that would save a setting the
// gateway cannot enforce. A country list with no GeoIP database to resolve
// clients against blocked nobody and saved with success (ADR 0044).
func validateGlobalSave(stored, proposed *gateonv1.GlobalConfig) error {
	// A provider the advisory could never call saved with success and then
	// fell back to the local analysis on every request (ADR 0070).
	if err := llm.Validate(proposed.GetAi()); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	// The release source is a host the gateway connects to on its own, and
	// what it serves is what the dashboard offers as the next version
	// (ADR 0085).
	if err := selfupdate.ValidateSource(proposed.GetUpdate().GetSourceUrl()); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	// The image is an argument to `docker run` on the gateway's own host, so a
	// new one must come from a ClamAV repository (ADR 0099). One already stored
	// is checked only for being an image: an install whose mirror predates the
	// allowlist can still save its other settings, and the install itself
	// refuses the image until the host's environment allows it.
	checkImage := hostsecurity.ValidateClamAVImage
	if img := proposed.GetWaf().GetClamav().GetDockerImage(); img == stored.GetWaf().GetClamav().GetDockerImage() {
		checkImage = hostsecurity.ValidateClamAVImageSyntax
	}
	if err := checkImage(proposed.GetWaf().GetClamav().GetDockerImage()); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	// A maintenance window that cannot be read would be skipped in favour of
	// the default one, and the gateway would restart at an hour nobody chose
	// (ADR 0087).
	if err := upgrade.ValidateConfig(proposed.GetUpdate()); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if err := security.ValidateGeoIPSave(stored.GetGeoip(), proposed.GetGeoip()); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	// A feed decides whom every entrypoint refuses; one read over plain
	// http:// lets anyone on the path decide that (ADR 0061).
	if err := reputation.ValidateFeedURLs(
		stored.GetSecurityAdvanced().GetIpReputation().GetFeedUrls(),
		proposed.GetSecurityAdvanced().GetIpReputation().GetFeedUrls(),
	); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	// The AI agent lists decide which clients pass as a crawler, under the
	// same rule as the feeds (ADR 0108).
	if err := aiagent.ValidateSources(
		stored.GetWaf().GetBotManagement().GetAiAgentRanges(),
		proposed.GetWaf().GetBotManagement().GetAiAgentRanges(),
	); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	// The hub is a host the gateway sends every security event to, with a
	// token; a URL it could not use, or plain http:// to another host with
	// the token on it, is refused here rather than failing quietly (ADR 0116).
	if err := wardeon.Validate(proposed.GetWardeon()); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	return nil
}

// authorizeGlobalSave refuses, as PermissionDenied naming the fields, a save
// by a caller who is not an administrator that changes a setting which
// decides who can reach or sign in to the management plane, whom the gateway
// trusts, or what record is kept of either. See ADR 0040.
func (s *ApiService) authorizeGlobalSave(ctx context.Context, stored, proposed *gateonv1.GlobalConfig) error {
	change := globalbound.Change{Stored: stored, View: config.WithSecretReferences(s.Globals, stored), Proposed: proposed}
	if err := globalbound.Authorize(s.boundaryCaller(ctx, stored), change); err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	return nil
}

// boundaryCaller is the caller as the administrator-only rule sees them,
// under the configuration in force.
func (s *ApiService) boundaryCaller(ctx context.Context, stored *gateonv1.GlobalConfig) globalbound.Caller {
	claims, present := callerClaims(ctx)
	return globalbound.Caller{
		Claims:        claims,
		ClaimsPresent: present,
		// The condition the management plane authenticates on (needsAuth in
		// internal/server): with it false the plane is open by configuration.
		AuthEnforced: stored.GetAuth().GetEnabled() && auth.Available(s.Auth),
	}
}

// errHostChangeRequiresAdmin refuses an install or removal of software on the
// gateway's own host by anyone but an administrator.
var errHostChangeRequiresAdmin = status.Error(codes.PermissionDenied,
	"only an administrator may install or remove ClamAV: it runs software on the gateway's own host")

// requireHostAdmin refuses a caller the administrator-only rule restricts.
// InstallClamav and UninstallClamav run docker or a package manager on the
// host; global:write, which the operator role holds, was all they asked for.
func (s *ApiService) requireHostAdmin(ctx context.Context) error {
	var stored *gateonv1.GlobalConfig
	if s.Globals != nil {
		stored = s.Globals.Get(ctx)
	}
	if s.boundaryCaller(ctx, stored).Restricted() {
		return errHostChangeRequiresAdmin
	}
	return nil
}

// auditRecordSettingsChange writes an audit entry for a change to the audit
// settings -- the audit section or the audit log's retention -- and reports
// whether it wrote one. It runs before the change is stored or applied, under
// the settings still in force, so switching audit off is the last thing the
// audit log records rather than something it never sees.
func (s *ApiService) auditRecordSettingsChange(ctx context.Context, stored, proposed *gateonv1.GlobalConfig) bool {
	changes := globalbound.RecordChanges(globalbound.Change{
		Stored: stored, View: config.WithSecretReferences(s.Globals, stored), Proposed: proposed,
	})
	if len(changes) == 0 {
		return false
	}
	s.logAudit(ctx, "update", "audit_config", "Changing audit settings: "+globalbound.DescribeRecordChanges(changes))
	return true
}

// auditProtectionChanges writes an audit entry for a change to the
// gateway-wide WAF and one for a change to alerting, before either is stored
// (ADR 0099).
//
// Both were recorded only as "Updated global configuration", which says
// nothing an alert can act on, and switching the WAF off is the first thing a
// takeover does to the traffic. Written before the change, under the alerting
// still in force, so an alert about alerting being switched off or re-pointed
// goes to the destinations it is being taken from.
func (s *ApiService) auditProtectionChanges(ctx context.Context, stored, proposed *gateonv1.GlobalConfig) {
	if d := describeWAFChange(stored.GetWaf(), proposed.GetWaf()); d != "" {
		s.logAudit(ctx, "update", "waf_config", "Changing WAF settings: "+d)
	}
	if !proto.Equal(alertingOf(stored), alertingOf(proposed)) {
		a := proposed.GetAlerting()
		s.logAudit(ctx, "update", "alerting_config", fmt.Sprintf(
			"Changing alerting: enabled %t, %d destinations, %d playbooks",
			a.GetEnabled(), len(a.GetDispatchers()), len(a.GetPlaybooks())))
	}
}

// alertingOf is c's alerting section, with none read as the empty one it
// means.
func alertingOf(c *gateonv1.GlobalConfig) *gateonv1.AlertingConfig {
	if a := c.GetAlerting(); a != nil {
		return a
	}
	return &gateonv1.AlertingConfig{}
}

// describeWAFChange names a change to what the gateway-wide WAF blocks --
// whether it runs, whether it only records, how hard it looks and for what --
// or "" when none of that changed. The section's other settings are saved
// with the configuration's own entry: they shape the WAF without switching
// its protection down, and an entry for every one of them would be an alert
// on every save.
func describeWAFChange(stored, proposed *gateonv1.WafConfig) string {
	var parts []string
	if stored.GetEnabled() != proposed.GetEnabled() {
		parts = append(parts, fmt.Sprintf("enabled %t -> %t", stored.GetEnabled(), proposed.GetEnabled()))
	}
	if stored.GetAuditOnly() != proposed.GetAuditOnly() {
		parts = append(parts, fmt.Sprintf("audit only %t -> %t", stored.GetAuditOnly(), proposed.GetAuditOnly()))
	}
	if stored.GetParanoiaLevel() != proposed.GetParanoiaLevel() {
		parts = append(parts, fmt.Sprintf("paranoia %d -> %d", stored.GetParanoiaLevel(), proposed.GetParanoiaLevel()))
	}
	if !proto.Equal(wafCategories(stored), wafCategories(proposed)) {
		parts = append(parts, "attack categories changed")
	}
	if stored.GetCustomDirectives() != proposed.GetCustomDirectives() {
		parts = append(parts, "custom directives changed")
	}
	return strings.Join(parts, ", ")
}

// wafCategories is w's categories, with none set read as an empty set: the
// two mean the same thing, and proto.Equal tells them apart.
func wafCategories(w *gateonv1.WafConfig) *gateonv1.WafCategories {
	if c := w.GetCategories(); c != nil {
		return c
	}
	return &gateonv1.WafCategories{}
}

// errorMessage is err's text without the gRPC status prefix, for the writers
// that answer a refusal in a response message rather than as an error.
func errorMessage(err error) string {
	return status.Convert(err).Message()
}

// errGlobalTLSBindingRetired refuses turning the global TLS Session Binding
// switch on (ADR 0046). It has no secret to bind with, so it could only ever
// refuse sessions; a switch already on is kept, does nothing, and is logged.
var errGlobalTLSBindingRetired = errors.New("security_advanced.tls_binding: the global TLS Session Binding " +
	"switch is retired and cannot be turned on; add a tls_binding middleware, with a secret, to the routes " +
	"that need it, on an entrypoint that asks for client certificates")

// errSessionKeyByReference refuses rotating, in the settings, a session key
// the configuration names by reference (ADR 0056). The reference is what every
// replica and every start on a fresh volume read; a key rotated here would be in
// force on this replica alone, and the second factors re-encrypted under it
// unreadable wherever the reference is read again.
var errSessionKeyByReference = errors.New("the session key comes from a reference (GATEON_SESSION_KEY in a " +
	"Helm install); change the value it names and restart, with GATEON_PREVIOUS_SESSION_KEY set to the old key " +
	"so stored second factors move to the new one")

// errGlobalWriteDenied refuses an internal writer whose caller may not write
// the global configuration. UpdateGlobalConfig is global:write; a fix applied
// from diagnostics, or any other fixed-purpose writer, is not a way around it.
var errGlobalWriteDenied = status.Error(codes.PermissionDenied,
	"changing the global configuration needs a permission your role does not have; nothing was changed")

// errGlobalStoreUnavailable is answered by an internal writer with no store.
var errGlobalStoreUnavailable = errors.New("global configuration store not available")

// editGlobal applies edit to a copy of the stored configuration and stores the
// result, under the same rules as UpdateGlobalConfig: global:write, and the
// administrator-only boundary fields.
//
// The fixed-purpose writers here (a recommendation, the ClamAV mode) used to
// edit the registry's live configuration in place and then store that same
// pointer: the stored and the proposed configuration were one object, so no
// comparison between them could see a change, and the edit reached the running
// gateway before the save succeeded or failed.
func (s *ApiService) editGlobal(ctx context.Context, edit func(*gateonv1.GlobalConfig)) error {
	if s.Globals == nil {
		return errGlobalStoreUnavailable
	}
	if !callerMayWrite(ctx, auth.ResourceGlobal) {
		return errGlobalWriteDenied
	}
	stored := s.Globals.Get(ctx)
	proposed, ok := proto.Clone(stored).(*gateonv1.GlobalConfig)
	if !ok || proposed == nil {
		proposed = &gateonv1.GlobalConfig{}
	}
	edit(proposed)
	if err := s.authorizeGlobalSave(ctx, stored, proposed); err != nil {
		return err
	}
	if err := validateGlobalSave(stored, proposed); err != nil {
		return err
	}
	return s.Globals.Update(ctx, proposed)
}
