// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"math"
	"testing"

	"github.com/gsoultan/gateon/internal/telemetry"
)

// A stored threat row can stand for many requests once repeats of a refusal
// fold into it (ADR 0114), and the dashboard shows that count as the
// anomaly's occurrences, which it already reads for findings a detector folds.
func TestAThreatShowsHowManyRequestsItStandsFor(t *testing.T) {
	for hits, want := range map[int64]int32{
		0: 0, 1: 1, 7: 7, math.MaxInt64: math.MaxInt32, -3: 0,
	} {
		a := ThreatToAnomaly(&telemetry.SecurityThreat{ID: "t", Hits: hits})
		if got := a.GetOccurrences(); got != want {
			t.Errorf("hits %d: occurrences = %d; want %d", hits, got, want)
		}
	}
}
