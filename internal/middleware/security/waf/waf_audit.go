// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package waf

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/gsoultan/gateon/internal/middleware/kind"
	"github.com/gsoultan/gateon/internal/middleware/security/waf/auditfile"
	"github.com/gsoultan/gateon/internal/security/redact"
	"github.com/gsoultan/gwaf"
	"github.com/gsoultan/gwaf/types"
)

// The WAF audit log used to be written by Coraza, configured through
// SecAuditLog directives. gwaf writes nothing anywhere — it hands back a
// decision and the embedder owns the logging — so gateon writes it.
//
// That is a better arrangement than it sounds. The old audit log recorded what
// Coraza thought had happened in Coraza's format; this one records gateon's own
// decision structure and is JSON per line, so it can be shipped without a
// parser.

// auditRecord is one line of the WAF audit log.
type auditRecord struct {
	Time        time.Time `json:"time"`
	Route       string    `json:"route"`
	Blocked     bool      `json:"blocked"`
	Status      int       `json:"status,omitempty"`
	RuleID      string    `json:"rule_id,omitempty"`
	Message     string    `json:"message,omitempty"`
	Severity    string    `json:"severity,omitempty"`
	Confidence  string    `json:"confidence,omitempty"`
	Score       int       `json:"score"`
	Reason      string    `json:"reason,omitempty"`
	Target      string    `json:"target,omitempty"`
	Key         string    `json:"key,omitempty"`
	Decoding    string    `json:"decoding,omitempty"`
	Method      string    `json:"method,omitempty"`
	URI         string    `json:"uri,omitempty"`
	ClientIP    string    `json:"client_ip,omitempty"`
	MatchedRule []string  `json:"matched_rules,omitempty"`

	// The fields below come from Decision.Explain() and exist so an operator can
	// answer "why was this blocked, and what do I do about it?" from the record
	// alone, without replaying the request.
	//
	// gwaf ships no UI on purpose, but its corollary is binding: every datum a
	// UI would need has to be reachable as a library API. gateon is the UI, so
	// this is the half of that contract gateon owes — the data was already
	// available through Explain() and simply was not being written down.

	// MatchedBytes is the exact span of the value that matched, truncated. It is
	// the difference between "SQLi in ARGS:q" and showing the operator the eight
	// bytes that did it.
	MatchedBytes string `json:"matched_bytes,omitempty"`

	// MatchedBytesWithheld says the match was inside a credential -- a
	// credential header, cookie or parameter -- so MatchedBytes is left out
	// and MatchedAt, with Target and Key, says where it was and how long
	// (ADR 0060).
	MatchedBytesWithheld bool `json:"matched_bytes_withheld,omitempty"`

	// MatchedAt is the byte offset and length of that span within the value.
	MatchedAt *auditSpan `json:"matched_at,omitempty"`

	// TransformChain is the transforms applied before the match. A block that
	// only makes sense after url_decode+lowercase is not obvious from the raw
	// request, and this is what explains it.
	TransformChain []string `json:"transform_chain,omitempty"`

	// Exception is the narrowest suppression that would stop this exact finding
	// without weakening the rule anywhere else. It is what turns a false
	// positive into a one-click fix instead of a rule somebody disables wholesale.
	Exception *auditException `json:"suggested_exception,omitempty"`
}

// auditSpan locates the match inside the value.
type auditSpan struct {
	Offset int `json:"offset"`
	Length int `json:"length"`
}

// auditException is the narrowest exception that suppresses one finding,
// rendered as data the API and dashboard can act on directly.
type auditException struct {
	RuleID uint32 `json:"rule_id"`
	Path   string `json:"path,omitempty"`
	Target string `json:"target,omitempty"`
	Key    string `json:"key,omitempty"`
}

// maxMatchedBytes bounds what the audit record copies out of a request.
//
// The matched span is attacker-controlled, and an audit log is read by humans
// and shipped to a SIEM. Writing an unbounded slice of a hostile request into
// both is how a log becomes an injection vector of its own.
const maxMatchedBytes = 256

// auditLog appends WAF decisions to a size-bounded file (auditfile).
//
// Writes are serialised through the file's mutex rather than a channel: the
// volume is bounded by the number of requests that actually match a rule,
// which on ordinary traffic is a rounding error, and a channel would add a
// goroutine and a queue whose overflow behaviour would then have to be
// designed. That holds only while relevantOnly is set, which is why it is
// the default (ADR 0112): with it off, every request takes the lock and a
// write(2).
type auditLog struct {
	file         *auditfile.File
	relevantOnly bool
}

// envAuditLogMaxMB overrides the tier's WAFAuditLogMaxBytes, in MiB; 0 lifts
// the bound.
const envAuditLogMaxMB = "GATEON_WAF_AUDIT_LOG_MAX_MB"

// auditLogLimit is the most bytes one WAF audit log and its rotated
// generation may hold together: GATEON_WAF_AUDIT_LOG_MAX_MB when it is a
// non-negative integer, else the profile's WAFAuditLogMaxBytes.
func auditLogLimit() int64 {
	if n, err := strconv.ParseInt(strings.TrimSpace(os.Getenv(envAuditLogMaxMB)), 10, 64); err == nil && n >= 0 {
		return n << 20
	}
	return config.CurrentTierDefaults().WAFAuditLogMaxBytes
}

// The audit log records no header or argument *values*, only rule identity,
// the collection and key that matched, the request line with the values of
// credential parameters masked, and up to maxMatchedBytes of what matched --
// unless the match was inside a credential, when it records only where and
// how long (matchedInCredential, ADR 0060).
//
// That is stronger than the redaction it replaces. Coraza's audit log wrote
// full transaction data and relied on a SecLang rule (1900300) listing headers
// to redact — a rule an operator could delete, and a list that only covered the
// header names somebody had thought of. Recording no values at all cannot be
// switched off and has nothing to keep in step.

// newAuditLog opens the audit log a config asks for, or returns nil when the
// config asks for none.
func newAuditLog(cfg WAFConfig) (*auditLog, error) {
	if cfg.auditLogConfined {
		f, err := openConfinedAuditLog(cfg.AuditLogPath)
		if err == nil {
			return &auditLog{file: f, relevantOnly: cfg.AuditLogRelevantOnly}, nil
		}
		logger.L.LogWarn("route WAF audit_log_path cannot be opened inside the audit directory; "+
			"writing the route's default audit log instead (ADR 0078)", "route", cfg.RouteID, "error", err)
		cfg.AuditLogPath = ""
	}
	path := resolveAuditLogPath(cfg)
	if path == "" {
		return nil, nil
	}
	if err := ensureAuditLogFile(path); err != nil {
		return nil, err
	}
	// 0600, not 0640 (auditfile): this file is captured attack traffic --
	// request paths, headers and matched payloads -- so group-readable is a
	// wider audience than it needs.
	f, err := openBoundedAuditLog(auditfile.OSDir{}, path, nil)
	if err != nil {
		return nil, err
	}
	return &auditLog{file: f, relevantOnly: cfg.AuditLogRelevantOnly}, nil
}

// openBoundedAuditLog opens name in dir under the profile's bound, and says
// so when an existing log had to be cut down to fit it.
func openBoundedAuditLog(dir auditfile.Dir, name string, closer io.Closer) (*auditfile.File, error) {
	f, dropped, err := auditfile.Open(dir, name, auditfile.Options{Limit: auditLogLimit(), Closer: closer})
	if err != nil {
		return nil, err
	}
	if dropped > 0 {
		logger.L.LogWarn("WAF audit log was over its size bound; kept its newest part as "+
			name+auditfile.RotatedSuffix+" and dropped the rest (ADR 0112)",
			"log", name, "dropped_bytes", dropped, "limit_bytes", auditLogLimit())
	}
	return f, nil
}

// record writes one decision.
func (a *auditLog) record(d gwaf.Decision, matches []gwaf.Match, o wafObservation) {
	if a == nil || a.file == nil {
		return
	}
	if a.relevantOnly && !d.Blocked() && len(matches) == 0 {
		return
	}

	rec := auditRecord{
		Time:     time.Now().UTC(),
		Route:    o.routeID,
		Blocked:  d.Blocked(),
		Status:   d.Status(),
		Message:  d.Message(),
		Score:    d.Score(),
		Reason:   fmt.Sprint(d.Reason()),
		Key:      d.Key(),
		Decoding: d.Interpretation(),
		Method:   o.request.Method,
		URI:      redact.URI(o.request.RequestURI),
	}
	if d.RuleID() != 0 {
		rec.RuleID = d.RuleID().String()
		rec.Severity = d.Severity().String()
		rec.Confidence = d.Confidence().String()
		rec.Target = d.Target().String()
	}
	for _, m := range matches {
		rec.MatchedRule = append(rec.MatchedRule, m.RuleID.String())
	}
	// Explain() is only meaningful once something matched; an allowed request
	// has nothing to explain and would cost a copy for an empty record.
	if d.RuleID() != 0 {
		e := d.Explain()
		explain(&rec, e, matchedInCredential(e, o.request))
	}

	line, err := json.Marshal(rec)
	if err != nil {
		return
	}

	if _, err := a.file.Write(append(line, '\n')); err != nil {
		logger.L.LogWarn("could not write the WAF audit log", "error", err)
	}
}

// Close releases the file.
func (a *auditLog) Close() error {
	if a == nil || a.file == nil {
		return nil
	}
	return a.file.Close()
}

// resolveAuditLogPath returns the file a config's audit log belongs in.
func resolveAuditLogPath(cfg WAFConfig) string {
	if p := strings.TrimSpace(cfg.AuditLogPath); p != "" {
		return p
	}
	name := sanitizeAuditName(cfg.RouteID)
	if name == "" {
		name = "waf"
	}
	return filepath.Join(auditLogDir(), name+"_audit.log")
}

// keyAuditLogPath is the route config key naming a WAF's audit log file.
const keyAuditLogPath = "audit_log_path"

// auditLogDir is the directory every route WAF's audit log lives in.
func auditLogDir() string {
	return filepath.Join(config.DataDir(), "audit", "waf")
}

// errAuditLogOutside is why a route's audit_log_path is refused.
var errAuditLogOutside = errors.New("a route WAF's audit log is a file under <data-dir>/audit/waf/; " +
	"give a name such as myroute.log (or team/myroute.log), with no \"..\" and no absolute path " +
	"elsewhere -- only an administrator chooses a path outside it, in the global WAF settings")

// routeAuditLogPath is where a route WAF's own audit_log_path writes: a
// file under auditLogDir, returned as a path relative to it (ADR 0078).
//
// The key is written by anyone who may edit a middleware, and the WAF creates
// the directory and appends captured request data to whatever file it names,
// so an unconfined value appended to the gateway's own configuration, a cron
// directory, or any other file the process can write. A relative name is
// read inside the directory; an absolute one is accepted only when it is
// already inside it (the default path an older dashboard stored); any ".."
// element is refused rather than resolved. This is the lexical half: the open
// (openConfinedAuditLog) refuses a symlink out of the directory.
func routeAuditLogPath(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	base, err := filepath.Abs(auditLogDir())
	if err != nil {
		return "", fmt.Errorf("resolve the audit directory: %w", err)
	}
	p := raw
	if filepath.IsAbs(p) {
		if p, err = filepath.Rel(base, filepath.Clean(p)); err != nil {
			return "", errAuditLogOutside
		}
	}
	for _, el := range strings.Split(filepath.ToSlash(p), "/") {
		if el == ".." {
			return "", errAuditLogOutside
		}
	}
	p = filepath.Clean(p)
	if p == "." || !filepath.IsLocal(p) {
		return "", errAuditLogOutside
	}
	return p, nil
}

// CheckAuditLogPathSave refuses, at save, a route WAF audit_log_path outside
// the audit directory (ADR 0078). A stored one predating the refusal keeps
// building and writes the route's default file instead (confineRouteAuditLog).
func CheckAuditLogPathSave(cfg map[string]string) error {
	v := strings.TrimSpace(cfg[keyAuditLogPath])
	if v == "" {
		return nil
	}
	if _, err := routeAuditLogPath(v); err != nil {
		return kind.CfgError(keyAuditLogPath, v, err)
	}
	return nil
}

// confineRouteAuditLog applies a route's own audit_log_path, own, to c: a
// path inside the audit directory is opened there, confined; one outside it
// is logged and dropped, so the route writes its default file. own is the
// route's value before the global WAF's is merged in -- the global path is an
// administrator's (a Boundary setting) and is used as given.
func confineRouteAuditLog(c *WAFConfig, own string) {
	own = strings.TrimSpace(own)
	if own == "" {
		return
	}
	rel, err := routeAuditLogPath(own)
	if err != nil {
		logger.L.LogWarn("ignoring a route WAF audit_log_path outside the audit directory; "+
			"writing the route's default audit log instead -- change it to a name under "+
			"<data-dir>/audit/waf/ (ADR 0078)", "route", c.RouteID, "audit_log_path", own)
		c.AuditLogPath = ""
		return
	}
	c.AuditLogPath = filepath.Join(auditLogDir(), rel)
	c.auditLogConfined = true
}

// openConfinedAuditLog opens path, a file under auditLogDir, through an
// os.Root on that directory, so neither a ".." nor a symlink -- in a parent
// or in the file itself -- reaches outside it.
func openConfinedAuditLog(path string) (*auditfile.File, error) {
	base := auditLogDir()
	rel, err := routeAuditLogPath(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(base, 0o750); err != nil {
		return nil, fmt.Errorf("create audit log dir %q: %w", base, err)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, fmt.Errorf("open audit log dir %q: %w", base, err)
	}
	if dir := filepath.Dir(rel); dir != "." {
		if err := root.MkdirAll(dir, 0o750); err != nil {
			_ = root.Close()
			return nil, fmt.Errorf("create audit log dir %q: %w", dir, err)
		}
	}
	// The root stays open for the log's life: rotation renames through it, so
	// a symlink planted later cannot redirect the rotated generation either.
	f, err := openBoundedAuditLog(root, rel, root)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	return f, nil
}

// sanitizeAuditName makes a route identifier safe to use as a file name.
//
// The route ID reaches this from configuration, so a name containing a path
// separator would otherwise choose where the log is written.
func sanitizeAuditName(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return strings.Trim(b.String(), "._")
}

// ensureAuditLogFile creates the log and its directory.
func ensureAuditLogFile(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create audit log dir %q: %w", dir, err)
	}
	// 0600, not 0640. This file is captured attack traffic — request paths,
	// headers and matched payloads — so group-readable is a wider audience
	// than it needs. The process writes and reads it as the same user.
	// #nosec G304 -- the audit log path is operator configuration, not request
	// input; ensureAuditLogFile creates it under that configured directory.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("create audit log file %q: %w", path, err)
	}
	return f.Close()
}

// explain copies the parts of a gwaf Explanation an operator acts on into the
// audit record.
//
// The matched bytes are truncated and the exception is flattened to plain data,
// so the record stays a record: something a SIEM can index and an API can return
// without holding a reference to a transaction that has already been recycled.
// When the match was inside a credential (withhold), the bytes are left out and
// the span, target and key say where it was.
func explain(rec *auditRecord, e gwaf.Explanation, withhold bool) {
	b := e.MatchedBytes()
	switch {
	case len(b) == 0:
	case withhold:
		rec.MatchedBytesWithheld = true
	default:
		if len(b) > maxMatchedBytes {
			b = b[:maxMatchedBytes]
		}
		// Copied rather than aliased: the explanation points into the
		// transaction's arena, which is pooled and reused by the next request.
		rec.MatchedBytes = string(b)
	}
	if span, ok := e.MatchedSpan(); ok {
		rec.MatchedAt = &auditSpan{Offset: int(span.Off), Length: int(span.Len)}
	}
	if chain := e.TransformChain(); len(chain) > 0 {
		rec.TransformChain = append(rec.TransformChain, chain...)
	}
	if x, ok := e.NarrowestException(); ok {
		rec.Exception = &auditException{
			RuleID: uint32(x.RuleID),
			Path:   x.Path,
			Target: x.Target.String(),
			Key:    x.Key,
		}
	}
}

// matchedInCredential reports whether the bytes a rule matched may be, or
// contain, a credential the request carried, so the audit log must not copy
// them (ADR 0060):
//
//   - anything a data-leak rule matched, inbound or outbound: what it matches
//     is the key, card number or token itself;
//   - a cookie, or any part of the joined argument string (defensive: gwaf
//     v0.6.2 reported neither collection for gateon's requests, and a Cookie
//     match arrives as the Cookie header);
//   - a request or response header named like a credential (Cookie,
//     Authorization, Set-Cookie, X-Api-Key), or a URI-valued header (Referer)
//     whose query string carries one;
//   - an argument named like a credential, or whose value has the shape of one;
//   - the request URI or line, when its query string carries one;
//   - a raw request body, when the matched bytes themselves hold something
//     shaped like a credential. A form, JSON or multipart body is parsed into
//     named arguments first, and a match inside a credential field arrives as
//     that argument.
func matchedInCredential(e gwaf.Explanation, r *http.Request) bool {
	if isDLPDecision(e.RuleID()) {
		return true
	}
	key := e.Key()
	switch e.Target().Kind {
	case types.TargetRequestCookies, types.TargetArgsJoined:
		return true
	case types.TargetRequestHeaders, types.TargetResponseHeaders:
		return redact.IsCredentialHeader(key) ||
			(redact.IsURIHeader(key) && carriesCredential(r.Header.Get(key)))
	case types.TargetArgs, types.TargetArgsGet, types.TargetArgsPost:
		// The span may be a few bytes of the value; the value's shape is read
		// from the query, which is all that is still in hand.
		return redact.IsCredentialParam(key) || redact.IsCredentialValue(string(e.MatchedBytes())) ||
			redact.IsCredentialValue(r.URL.Query().Get(key))
	case types.TargetRequestURI, types.TargetRequestLine:
		return carriesCredential(r.RequestURI)
	case types.TargetRequestBody:
		matched := string(e.MatchedBytes())
		return redact.Text(matched) != matched
	}
	return false
}

// carriesCredential reports whether a URI's query string carries a
// credential redact.URI would mask.
func carriesCredential(uri string) bool { return redact.URI(uri) != uri }
