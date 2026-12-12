// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/middleware"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// cloudflareRPCs answers TestCloudflareToken and counts the calls that reach
// it; the test itself is in internal/cloudflare and internal/api.
type cloudflareRPCs struct {
	GlobalAndAuthAPI
	calls int
}

func (c *cloudflareRPCs) TestCloudflareToken(context.Context, *gateonv1.TestCloudflareTokenRequest) (*gateonv1.TestCloudflareTokenResponse, error) {
	c.calls++
	return &gateonv1.TestCloudflareTokenResponse{Ok: true, Configured: true, Message: "Cloudflare accepted the token."}, nil
}

func postCloudflareTest(t *testing.T, svc GlobalAndAuthAPI, role string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	registerMiddlewareHandlers(mux, svc, &Deps{})
	req := httptest.NewRequest(http.MethodPost, "/v1/cloudflare/test", nil)
	req = req.WithContext(context.WithValue(req.Context(), middleware.UserContextKey,
		&auth.Claims{ID: "u-" + role, Username: role, Role: role}))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

// TestCloudflareTestRESTServesTheRPC: the endpoint returns the RPC's answer
// under the field names the dashboard reads.
func TestCloudflareTestRESTServesTheRPC(t *testing.T) {
	svc := &cloudflareRPCs{}
	rr := postCloudflareTest(t, svc, auth.RoleAdmin)
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || rr.Code != http.StatusOK {
		t.Fatalf("POST /v1/cloudflare/test: %d %s", rr.Code, rr.Body)
	}
	if body["ok"] != true || body["configured"] != true || body["message"] == "" {
		t.Fatalf("body = %v", body)
	}
}

// TestCloudflareTestNeedsTheRightToChangeSettings: the test spends a call on
// the stored token, so a viewer is refused before it is made.
func TestCloudflareTestNeedsTheRightToChangeSettings(t *testing.T) {
	svc := &cloudflareRPCs{}
	if rr := postCloudflareTest(t, svc, auth.RoleViewer); rr.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d", rr.Code)
	}
	if svc.calls != 0 {
		t.Fatal("a viewer's request reached Cloudflare")
	}
}
