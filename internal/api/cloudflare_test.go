// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/gsoultan/gateon/internal/config"
)

// TestCloudflareTokenWithNoneSaved answers rather than fails, so the
// dashboard can offer to add one.
func TestCloudflareTokenWithNoneSaved(t *testing.T) {
	s := &ApiService{Globals: config.NewGlobalRegistry(filepath.Join(t.TempDir(), "global.json"))}
	res, err := s.TestCloudflareToken(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.GetOk() || res.GetConfigured() || res.GetMessage() == "" {
		t.Fatalf("res = %v", res)
	}
}
