// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package telemetry

import (
	"errors"
	"testing"
	"time"
)

// A Wardeon hub may have an address blocked here (ADR 0117). The block list is
// the one place that says what stands of it, so what is asked of it here is
// what the hub is told.

func hubBlocks(t *testing.T) []HubBlock {
	t.Helper()
	all, err := HubBlocks(t.Context(), 10)
	if err != nil {
		t.Fatalf("HubBlocks: %v", err)
	}
	return all
}

func TestAHubBlockStandsUntilTheHubEndsIt(t *testing.T) {
	onEachShunEngine(t, func(t *testing.T) {
		const ip = "203.0.113.50"
		if IsIPMitigated(ip) { // which is remembered
			t.Fatal("nobody blocked it")
		}
		if err := BlockForHub(t.Context(), 7, ip, time.Hour); err != nil {
			t.Fatal(err)
		}
		if !IsIPMitigated(ip) {
			t.Fatal("the address is served right after it was blocked")
		}
		purgeShunCache() // as after a restart
		if !IsIPMitigated(ip) {
			t.Fatal("the block is gone once the cache is")
		}
		all := hubBlocks(t)
		if len(all) != 1 || all[0].ID != 7 || all[0].IP != ip {
			t.Fatalf("standing = %+v", all)
		}
		if left := time.Until(all[0].Until); left < 59*time.Minute || left > time.Hour {
			t.Errorf("it lasts %s more, want an hour", left)
		}
		if err := ReleaseForHub(t.Context(), all[0]); err != nil {
			t.Fatal(err)
		}
		if IsIPMitigated(ip) || len(hubBlocks(t)) != 0 {
			t.Error("the hub ended the block and it stands")
		}
	})
}

func TestAHubBlockLapses(t *testing.T) {
	onEachShunEngine(t, func(t *testing.T) {
		const ip = "203.0.113.51"
		if err := BlockForHub(t.Context(), 7, ip, time.Second); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for IsIPMitigated(ip) || len(hubBlocks(t)) != 0 {
			if time.Now().After(deadline) {
				t.Fatal("a block of one second stands after five")
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
}

// What an operator decided here is neither shortened nor lifted from the hub,
// and what they lifted is not reported as standing.
func TestAHubBlockGivesWayToAnOperator(t *testing.T) {
	onEachShunEngine(t, func(t *testing.T) {
		const held, replaced, lifted = "203.0.113.52", "203.0.113.53", "203.0.113.54"
		if err := MarkIPMitigated(held, "ours"); err != nil {
			t.Fatal(err)
		}
		var longer *BlockedLongerError
		if err := BlockForHub(t.Context(), 1, held, time.Hour); !errors.As(err, &longer) || !longer.Until.IsZero() {
			t.Errorf("over an operator's block with no end: %v", err)
		}
		if err := MarkIPMitigatedFor(held, "ours", 2*time.Hour); err != nil {
			t.Fatal(err)
		}
		if err := BlockForHub(t.Context(), 1, held, time.Hour); !errors.As(err, &longer) || longer.Until.IsZero() {
			t.Errorf("over a longer one: %v", err)
		}

		for id, ip := range []string{replaced, lifted} {
			if err := BlockForHub(t.Context(), uint64(id+2), ip, time.Hour); err != nil { // #nosec G115
				t.Fatal(err)
			}
		}
		before := hubBlocks(t)
		if len(before) != 2 {
			t.Fatalf("standing = %+v, want two", before)
		}
		if err := MarkIPMitigated(replaced, "ours"); err != nil {
			t.Fatal(err)
		}
		if err := MarkIPUnmitigated(lifted); err != nil {
			t.Fatal(err)
		}
		if all := hubBlocks(t); len(all) != 0 {
			t.Errorf("standing = %+v, want none", all)
		}
		for _, b := range before {
			if err := ReleaseForHub(t.Context(), b); err != nil {
				t.Fatal(err)
			}
		}
		if !IsIPMitigated(replaced) {
			t.Error("the hub ended a block that an operator had taken over")
		}
	})
}

// An automatic shun is shorter than what somebody decided, and gives way.
func TestAHubBlockOutlastsAnAutomaticShun(t *testing.T) {
	onEachShunEngine(t, func(t *testing.T) {
		const ip = "203.0.113.55"
		if res, err := ShunAutomatically(ip, "probing"); err != nil || !res.Shunned() {
			t.Fatalf("shun = %+v, %v", res, err)
		}
		if err := BlockForHub(t.Context(), 9, ip, 24*time.Hour); err != nil {
			t.Fatal(err)
		}
		if all := hubBlocks(t); len(all) != 1 || time.Until(all[0].Until) < 23*time.Hour {
			t.Errorf("standing = %+v", all)
		}
	})
}

func TestAHubBlockOfIPv6CoversItsNetwork(t *testing.T) {
	onEachShunEngine(t, func(t *testing.T) {
		if err := BlockForHub(t.Context(), 3, "2001:db8:1:2::7", time.Hour); err != nil {
			t.Fatal(err)
		}
		if !IsIPMitigated("2001:db8:1:2::99") {
			t.Error("the rest of the /64 is served")
		}
		if err := ReleaseForHub(t.Context(), hubBlocks(t)[0]); err != nil {
			t.Fatal(err)
		}
		if IsIPMitigated("2001:db8:1:2::7") {
			t.Error("the address is blocked after the release")
		}
	})
}

// An operator who types a reason that begins like the hub's does not make the
// hub end their block.
func TestAReasonThatOnlyBeginsLikeTheHubsIsNotOne(t *testing.T) {
	onEachShunEngine(t, func(t *testing.T) {
		if err := MarkIPMitigatedFor("203.0.113.56", hubReason+"of yesterday", time.Hour); err != nil {
			t.Fatal(err)
		}
		if all := hubBlocks(t); len(all) != 0 {
			t.Errorf("standing = %+v", all)
		}
	})
}
