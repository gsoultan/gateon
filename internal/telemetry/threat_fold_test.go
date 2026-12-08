// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package telemetry

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsoultan/gateon/internal/testutil"
)

// countAudits replaces the threat audit with a counter for the test.
func countAudits(t *testing.T) *atomic.Int64 {
	t.Helper()
	var n atomic.Int64
	prev := auditThreat
	auditThreat = func(*SecurityThreat) { n.Add(1) }
	t.Cleanup(func() { auditThreat = prev })
	return &n
}

func storedRows(t *testing.T, sourceIP string) []*SecurityThreat {
	t.Helper()
	var out []*SecurityThreat
	for _, th := range GetSecurityThreatsLite(t.Context(), 500, 0, &ThreatFilter{Search: sourceIP}) {
		if th.SourceIP == sourceIP {
			out = append(out, th)
		}
	}
	return out
}

// A shunned address retrying was a security_threats row and an audit row per
// request, so the tables grew at the rate of the flood and said nothing new
// after the first. Now the repeats inside the window fold into the first row,
// which counts them, and only the first is audited (ADR 0114). Every count the
// dashboard reads still says how many requests were refused.
//
// On SQLite and, when GATEON_TEST_POSTGRES_DSN is set, on Postgres, whose SUM
// types differ.
func TestARefusalRepeatedInsideTheWindowIsOneCountedRow(t *testing.T) {
	engines := map[string]func(t *testing.T) string{
		"sqlite":   func(t *testing.T) string { return "sqlite://" + migratedSQLite(t, "fold.db") },
		"postgres": func(t *testing.T) string { return testutil.PostgresDSN(t, "skipping the Postgres run") },
	}
	for name, dsn := range engines {
		t.Run(name, func(t *testing.T) {
			openTrendStore(t, dsn(t))
			checkRefusalFolds(t)
		})
	}
}

func checkRefusalFolds(t *testing.T) {
	audits := countAudits(t)
	const ip, requests = "100.64.114.1", 60
	record := func(n int) {
		for range n {
			RecordSecurityThreat(SecurityThreat{Type: typeIPMitigation, SourceIP: ip, RouteID: "api",
				ActionTaken: ActionBlocked, Category: "mitigation", Time: time.Now()})
		}
	}
	// Across two flushes: repeats fold into a row already written.
	record(requests / 2)
	FlushThreats()
	record(requests / 2)
	FlushThreats()

	rows := storedRows(t, ip)
	if len(rows) != 1 {
		t.Fatalf("%d refusals of one shunned address stored as %d rows; want 1", requests, len(rows))
	}
	if rows[0].Hits != requests {
		t.Fatalf("the row stands for %d requests; want %d", rows[0].Hits, requests)
	}
	if got := audits.Load(); got != 1 {
		t.Fatalf("%d audit entries for one folded refusal; want 1", got)
	}
	if got := CountThreatRequests(t.Context()); got != requests {
		t.Errorf("CountThreatRequests = %d; want %d", got, requests)
	}
	if got := CountSecurityThreats(t.Context(), nil); got != 1 {
		t.Errorf("CountSecurityThreats = %d rows; want 1", got)
	}
	for _, src := range GetTopThreatSources(t.Context(), 5) {
		if src.Label == ip && src.Value != requests {
			t.Errorf("top sources counts %v for %s; want %d", src.Value, ip, requests)
		}
	}
	trend := GetAttackTrend(t.Context(), 1)
	var total uint64
	for _, b := range trend {
		total += b.Requests
	}
	if total != requests {
		t.Errorf("the attack trend sums to %v; want %d", total, requests)
	}
}

// Only a refusal that repeats a decision or a policy folds. A WAF finding is
// evidence -- the analysis engine and the fingerprint block weigh each one --
// and each keeps its own row and its own audit entry.
func TestEachWAFFindingKeepsItsOwnRow(t *testing.T) {
	freshStore(t)
	audits := countAudits(t)
	const ip, findings = "100.64.114.2", 5
	for range findings {
		RecordSecurityThreat(SecurityThreat{Type: "waf_blocked", SourceIP: ip, RouteID: "api",
			ActionTaken: ActionBlocked, Time: time.Now()})
	}
	FlushThreats()
	rows := storedRows(t, ip)
	if len(rows) != findings {
		t.Fatalf("%d WAF findings stored as %d rows; want %d", findings, len(rows), findings)
	}
	for _, r := range rows {
		if r.Hits != 1 {
			t.Errorf("WAF finding %s stands for %d requests; want 1", r.ID, r.Hits)
		}
	}
	if got := audits.Load(); got != findings {
		t.Errorf("%d audit entries for %d findings", got, findings)
	}
}

func TestWhatFolds(t *testing.T) {
	for _, tc := range []struct {
		th   SecurityThreat
		want bool
	}{
		{SecurityThreat{Type: typeIPMitigation, ActionTaken: ActionBlocked}, true},
		{SecurityThreat{Type: typeUserMitigation, ActionTaken: ActionBlocked}, true},
		{SecurityThreat{Type: threatReputationBlock, ActionTaken: ActionBlocked}, true},
		{SecurityThreat{Type: ThreatWAFReputationBlock, ActionTaken: ActionBlocked, Mitigated: true}, true},
		{SecurityThreat{Type: threatRateLimit, ActionTaken: ActionBlocked}, true},
		{SecurityThreat{Type: threatGeoIPBlock, ActionTaken: ActionBlocked}, true},
		{SecurityThreat{Type: threatBotDetected, ActionTaken: ActionChallenged}, true},
		// Not refused: nothing to repeat.
		{SecurityThreat{Type: threatRateLimit, ActionTaken: ActionThrottled}, false},
		// Findings and detections.
		{SecurityThreat{Type: "waf_blocked", ActionTaken: ActionBlocked, Mitigated: true}, false},
		{SecurityThreat{Type: "sqli_detected", ActionTaken: ActionDetected, Observed: true}, false},
		{SecurityThreat{Type: threatHoneypotTriggered, ActionTaken: ActionBlocked}, false},
	} {
		if _, got := foldKey(&tc.th); got != tc.want {
			t.Errorf("%s/%s folds = %v; want %v", tc.th.Type, tc.th.ActionTaken, got, tc.want)
		}
	}
}
