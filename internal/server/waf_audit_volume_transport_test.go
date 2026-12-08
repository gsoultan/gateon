// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net/http"
	"testing"

	wafmw "github.com/gsoultan/gateon/internal/middleware/security/waf"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// requireRelevantOnly checks what the gateway-wide WAF engine will be built
// with, read the way NewGlobalWAF reads it, not what was stored.
func requireRelevantOnly(t *testing.T, a *adminAPI, transport string, want bool) {
	t.Helper()
	e := wafmw.EffectiveGlobal(context.Background(), a.reg)
	if e.Mode == wafmw.ModeOff {
		t.Fatalf("after %s the gateway-wide WAF is off", transport)
	}
	if e.AuditLogRelevantOnly != want {
		t.Errorf("after %s the WAF audit log is relevant-only=%v, want %v", transport, e.AuditLogRelevantOnly, want)
	}
}

// TestWAFAuditAllRequestsTakesEffectOnEveryTransport: ADR 0112. The dashboard's
// "Audit log every request" switch is PUT /v1/global with waf.auditLogAllRequests;
// gRPC is UpdateGlobalConfig. Unset, the log holds only relevant requests; a save
// on either transport turns every-request logging on, and off again.
func TestWAFAuditAllRequestsTakesEffectOnEveryTransport(t *testing.T) {
	t.Run("REST", func(t *testing.T) {
		a, _ := newAdminAPI(t)
		for _, all := range []bool{true, false} {
			conf := a.readGlobalJSON(t)
			w := section(t, conf, "waf")
			w["enabled"], w["auditLogAllRequests"] = true, all
			if code, body := a.putGlobalJSON(t, conf); code != http.StatusOK {
				t.Fatalf("PUT /v1/global with auditLogAllRequests=%v: %d %s", all, code, body)
			}
			if got, _ := section(t, a.readGlobalJSON(t), "waf")["auditLogAllRequests"].(bool); got != all {
				t.Errorf("GET /v1/global reads auditLogAllRequests=%v after saving %v", got, all)
			}
			requireRelevantOnly(t, a, "a REST save", !all)
		}
	})

	t.Run("gRPC", func(t *testing.T) {
		a, _ := newAdminAPI(t)
		for _, all := range []bool{true, false} {
			resp, err := a.grpc.GetGlobalConfig(context.Background(), &gateonv1.GetGlobalConfigRequest{})
			if err != nil {
				t.Fatal(err)
			}
			conf := resp.GetConfig()
			if conf.Waf == nil {
				conf.Waf = &gateonv1.WafConfig{}
			}
			conf.Waf.Enabled, conf.Waf.AuditLogAllRequests = true, all
			if _, err := a.grpc.UpdateGlobalConfig(context.Background(), &gateonv1.UpdateGlobalConfigRequest{Config: conf}); err != nil {
				t.Fatalf("gRPC UpdateGlobalConfig with audit_log_all_requests=%v: %v", all, err)
			}
			requireRelevantOnly(t, a, "a gRPC save", !all)
		}
	})
}
