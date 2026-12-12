// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/middleware"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// publishRPCs records what the REST endpoints hand the RPCs.
type publishRPCs struct {
	GlobalAndAuthAPI
	host, hash string
	calls      int
	err        error
}

func (p *publishRPCs) PlanPublish(_ context.Context, req *gateonv1.PlanPublishRequest) (*gateonv1.PublishPlan, error) {
	p.calls++
	p.host = req.GetRequest().GetHost()
	if p.err != nil {
		return nil, p.err
	}
	return &gateonv1.PublishPlan{PlanHash: "h1"}, nil
}

func (p *publishRPCs) Publish(_ context.Context, req *gateonv1.ApplyPublishRequest) (*gateonv1.PublishResult, error) {
	p.calls++
	p.host, p.hash = req.GetRequest().GetHost(), req.GetPlanHash()
	if p.err != nil {
		return nil, p.err
	}
	return &gateonv1.PublishResult{Ok: true}, nil
}

func postPublish(t *testing.T, svc GlobalAndAuthAPI, role, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	registerMiddlewareHandlers(mux, svc, &Deps{})
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), middleware.UserContextKey,
		&auth.Claims{ID: "u-" + role, Username: role, Role: role}))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

// TestPublishRESTPassesTheRequestThrough: the dashboard's camelCase body
// reaches the RPC, and its answer comes back in the dashboard's field names.
func TestPublishRESTPassesTheRequestThrough(t *testing.T) {
	svc := &publishRPCs{}
	rr := postPublish(t, svc, auth.RoleOperator, "/v1/publish/plan", `{"request":{"host":"app.example.com"}}`)
	var plan map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &plan); err != nil || rr.Code != http.StatusOK || plan["planHash"] != "h1" {
		t.Fatalf("plan: %d %s", rr.Code, rr.Body)
	}
	if svc.host != "app.example.com" {
		t.Fatalf("host = %q", svc.host)
	}
	rr = postPublish(t, svc, auth.RoleOperator, "/v1/publish", `{"request":{"host":"app.example.com"},"planHash":"h1"}`)
	if rr.Code != http.StatusOK || svc.hash != "h1" {
		t.Fatalf("publish: %d %s hash=%q", rr.Code, rr.Body, svc.hash)
	}
}

// TestPublishRESTRefusesAViewer before the RPC runs.
func TestPublishRESTRefusesAViewer(t *testing.T) {
	svc := &publishRPCs{}
	for _, path := range []string{"/v1/publish/plan", "/v1/publish"} {
		if rr := postPublish(t, svc, auth.RoleViewer, path, `{}`); rr.Code != http.StatusForbidden {
			t.Fatalf("%s as viewer: %d", path, rr.Code)
		}
	}
	if svc.calls != 0 {
		t.Fatalf("the RPC ran %d times for a viewer", svc.calls)
	}
}

// TestPublishRESTKeepsTheRefusal: a changed plan is a 400 with the reason,
// not a 500, so the dashboard can say to review the plan again.
func TestPublishRESTKeepsTheRefusal(t *testing.T) {
	svc := &publishRPCs{err: status.Error(codes.FailedPrecondition, "the plan changed; review it again")}
	rr := postPublish(t, svc, auth.RoleOperator, "/v1/publish", `{"planHash":"old"}`)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "review it again") {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	svc.err = status.Error(codes.ResourceExhausted, "busy")
	if rr := postPublish(t, svc, auth.RoleOperator, "/v1/publish", `{}`); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("busy: %d", rr.Code)
	}
}

func (p *publishRPCs) ListManagedCertificates(_ context.Context, req *gateonv1.ListManagedCertificatesRequest) (*gateonv1.ListManagedCertificatesResponse, error) {
	p.calls++
	return &gateonv1.ListManagedCertificatesResponse{Page: req.GetPage(), PageSize: req.GetPageSize(),
		Certificates: []*gateonv1.ManagedCertificate{{Id: "a", CertificateId: "managed-a"}}}, nil
}

// TestManagedCertificatesREST serves the RPC's page to whoever reads
// certificates, passing the page through.
func TestManagedCertificatesREST(t *testing.T) {
	svc := &publishRPCs{}
	mux := http.NewServeMux()
	registerCertHandlers(mux, svc)
	req := httptest.NewRequest(http.MethodGet, "/v1/certs/managed?page=2&pageSize=5", nil)
	req = req.WithContext(context.WithValue(req.Context(), middleware.UserContextKey,
		&auth.Claims{ID: "u", Username: "v", Role: auth.RoleViewer}))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || rr.Code != http.StatusOK {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	if body["page"] != float64(2) || body["pageSize"] != float64(5) || len(body["certificates"].([]any)) != 1 {
		t.Fatalf("body %v", body)
	}
}
