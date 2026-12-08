// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package threatfold

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func drained(f *Folder, now time.Time) map[string]int64 {
	got := map[string]int64{}
	f.Drain(now, func(id string, n int64) { got[id] += n })
	return got
}

func TestRepeatsInsideTheWindowFoldIntoTheFirstRow(t *testing.T) {
	f := New(Limits{Window: time.Minute, MaxOpen: 8})
	k := Key{Type: "ip_mitigation", SourceIP: "198.51.100.7", Action: "blocked"}
	if f.Fold(k, t0) {
		t.Fatal("the first refusal folded into nothing")
	}
	f.Open(k, "row-1", t0)
	for i := range 99 {
		if !f.Fold(k, t0.Add(time.Duration(i)*100*time.Millisecond)) {
			t.Fatalf("repeat %d inside the window was not folded", i)
		}
	}
	if got := drained(f, t0.Add(30*time.Second)); got["row-1"] != 99 {
		t.Fatalf("drain = %v, want 99 repeats on row-1", got)
	}
	if got := drained(f, t0.Add(31*time.Second)); len(got) != 0 {
		t.Fatalf("a second drain handed over %v; repeats are counted once", got)
	}
}

func TestARefusalAfterTheWindowOpensANewRowAndKeepsTheOldCount(t *testing.T) {
	f := New(Limits{Window: time.Minute, MaxOpen: 8})
	k := Key{Type: "rate_limit", SourceIP: "198.51.100.7", RouteID: "api", Action: "blocked"}
	f.Open(k, "row-1", t0)
	f.Fold(k, t0.Add(time.Second))
	f.Fold(k, t0.Add(2*time.Second))

	later := t0.Add(time.Minute)
	if f.Fold(k, later) {
		t.Fatal("a refusal at the end of the window folded into a closed row")
	}
	f.Open(k, "row-2", later)
	f.Fold(k, later.Add(time.Second))

	got := drained(f, later.Add(2*time.Second))
	if got["row-1"] != 2 || got["row-2"] != 1 {
		t.Fatalf("drain = %v, want row-1: 2 and row-2: 1", got)
	}
}

func TestDifferentRefusalsDoNotFoldTogether(t *testing.T) {
	f := New(Limits{Window: time.Minute, MaxOpen: 8})
	base := Key{Type: "ip_mitigation", SourceIP: "198.51.100.7", Fingerprint: "a", RouteID: "r", Action: "blocked"}
	f.Open(base, "row-1", t0)
	for _, k := range []Key{
		{Type: "rate_limit", SourceIP: base.SourceIP, Fingerprint: "a", RouteID: "r", Action: "blocked"},
		{Type: base.Type, SourceIP: "198.51.100.8", Fingerprint: "a", RouteID: "r", Action: "blocked"},
		{Type: base.Type, SourceIP: base.SourceIP, Fingerprint: "b", RouteID: "r", Action: "blocked"},
		{Type: base.Type, SourceIP: base.SourceIP, Fingerprint: "a", RouteID: "s", Action: "blocked"},
		{Type: base.Type, SourceIP: base.SourceIP, Fingerprint: "a", RouteID: "r", Action: "challenged"},
	} {
		if f.Fold(k, t0.Add(time.Second)) {
			t.Errorf("%+v folded into the row of %+v", k, base)
		}
	}
}

// The key is request data, so the open rows are bounded whatever the traffic:
// a refusal that finds the table full is a row of its own, never lost.
func TestOpenRowsAreBounded(t *testing.T) {
	f := New(Limits{Window: time.Minute, MaxOpen: 2})
	for i, ip := range []string{"a", "b", "c"} {
		f.Open(Key{SourceIP: ip}, ip, t0.Add(time.Duration(i)))
	}
	if f.Len() != 2 {
		t.Fatalf("%d rows open, want the bound of 2", f.Len())
	}
	if f.Fold(Key{SourceIP: "c"}, t0.Add(time.Second)) {
		t.Fatal("a refusal past the bound folded into a row that was never opened")
	}
	f.Drain(t0.Add(2*time.Minute), func(string, int64) {})
	if f.Len() != 0 {
		t.Fatalf("%d rows still open after their window ended", f.Len())
	}
}

func TestAZeroWindowFoldsNothing(t *testing.T) {
	f := New(Limits{Window: 0, MaxOpen: 8})
	k := Key{SourceIP: "a"}
	f.Open(k, "row-1", t0)
	if f.Fold(k, t0) {
		t.Fatal("folding is off and a refusal folded")
	}
	var nilFolder *Folder
	if nilFolder.Fold(k, t0) || nilFolder.Len() != 0 {
		t.Fatal("a nil Folder folded")
	}
}

func TestLimitsFromTheEnvironment(t *testing.T) {
	base := Limits{Window: time.Minute, MaxOpen: 100}
	t.Setenv(EnvWindowSeconds, "0")
	t.Setenv(EnvMaxOpen, "7")
	if got := base.WithEnv(); got.Window != 0 || got.MaxOpen != 7 {
		t.Fatalf("WithEnv = %+v, want folding off and 7 open", got)
	}
	t.Setenv(EnvWindowSeconds, "soon")
	t.Setenv(EnvMaxOpen, "-1")
	if got := base.WithEnv(); got != base {
		t.Fatalf("malformed overrides changed the limits: %+v", got)
	}
}
