// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package waf

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gsoultan/gateon/internal/middleware/security"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// auditLinesFor sends one clean and one SQLi request through a gateway-wide
// WAF built from w, writing its audit log into a temporary file, and returns
// the lines that log holds.
func auditLinesFor(t *testing.T, w *gateonv1.WafConfig) []string {
	t.Helper()
	t.Setenv(testReputationEnv, "1")
	InvalidateWAFCache()
	t.Cleanup(InvalidateWAFCache)
	w.Enabled, w.ParanoiaLevel = true, 1
	w.AuditLogPath = filepath.Join(t.TempDir(), "global_audit.log")
	mw, err := NewGlobalWAF(security.Deps{GlobalStore: &mockGlobalConfigStore{config: &gateonv1.GlobalConfig{Waf: w}}})
	if err != nil || mw == nil {
		t.Fatalf("NewGlobalWAF: %v", err)
	}
	h := mw(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusOK) }))
	for _, c := range []struct {
		url, rep string
		want     int
	}{
		{"/?name=test", "100", http.StatusOK},
		{"/?id=1%27%20OR%20%271%27%3D%271%20--%20", "0", http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, c.url, nil)
		req.Header.Set("X-Gateon-Test-Reputation", c.rep)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != c.want {
			t.Fatalf("%s: status %d, want %d", c.url, rr.Code, c.want)
		}
	}
	b, err := os.ReadFile(w.AuditLogPath)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// ADR 0112. audit_log_relevant_only is a plain bool, so an install that never
// set it read false and the global WAF wrote a "no_match" line for every clean
// request -- 220 bytes each, 1.9 GB a day at 100 req/s. Unset, the log now
// holds only what matched.
func TestGlobalAuditLogSkipsCleanRequestsByDefault(t *testing.T) {
	lines := auditLinesFor(t, &gateonv1.WafConfig{})
	if len(lines) != 1 || !strings.Contains(lines[0], `"blocked":true`) {
		t.Fatalf("default audit log holds %d lines %q, want only the blocked request", len(lines), lines)
	}
}

// Every request is still one switch away, and that switch is what is read.
func TestGlobalAuditLogAllRequestsLogsCleanOnes(t *testing.T) {
	lines := auditLinesFor(t, &gateonv1.WafConfig{AuditLogAllRequests: true})
	if len(lines) != 2 || !strings.Contains(lines[0], `"reason":"no_match"`) {
		t.Fatalf("audit_log_all_requests: log holds %q, want the clean and the blocked request", lines)
	}
}

// An explicit audit_log_relevant_only keeps the log to relevant requests
// whatever the new switch says: the older setting is still read.
func TestGlobalAuditLogRelevantOnlyStillHonoured(t *testing.T) {
	lines := auditLinesFor(t, &gateonv1.WafConfig{AuditLogRelevantOnly: true, AuditLogAllRequests: true})
	if len(lines) != 1 {
		t.Fatalf("audit_log_relevant_only=true: log holds %q, want only the blocked request", lines)
	}
}

// The bound comes from the profile, and the environment overrides it.
func TestAuditLogLimitEnv(t *testing.T) {
	t.Setenv(envAuditLogMaxMB, "3")
	if got := auditLogLimit(); got != 3<<20 {
		t.Fatalf("GATEON_WAF_AUDIT_LOG_MAX_MB=3: limit %d", got)
	}
	t.Setenv(envAuditLogMaxMB, "0")
	if got := auditLogLimit(); got != 0 {
		t.Fatalf("GATEON_WAF_AUDIT_LOG_MAX_MB=0 should lift the bound, got %d", got)
	}
	t.Setenv(envAuditLogMaxMB, "")
	if got := auditLogLimit(); got <= 0 {
		t.Fatalf("profile default limit %d, want a bound", got)
	}
}

// The WAF's audit log is opened under the bound: a log grown before it
// existed is cut to its newest half on the first start after the upgrade.
func TestAuditLogOpensUnderTheBound(t *testing.T) {
	t.Setenv(envAuditLogMaxMB, "1")
	p := filepath.Join(t.TempDir(), "old_audit.log")
	if err := os.WriteFile(p, []byte(strings.Repeat(`{"reason":"no_match"}`+"\n", 100_000)), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := newAuditLog(WAFConfig{AuditLogPath: p})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	cur, _ := os.Stat(p)
	old, err := os.Stat(p + ".1")
	if err != nil {
		t.Fatal(err)
	}
	if cur.Size() != 0 || old.Size() > 1<<19 {
		t.Fatalf("after open: log %d bytes, rotated %d bytes; want 0 and at most %d", cur.Size(), old.Size(), 1<<19)
	}
}
