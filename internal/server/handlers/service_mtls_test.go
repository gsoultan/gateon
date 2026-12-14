// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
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

type mtlsRPCs struct {
	calls   []string
	enabled bool
	err     error
}

func (m *mtlsRPCs) SetServiceMutualTLS(_ context.Context, req *gateonv1.SetServiceMutualTLSRequest) (*gateonv1.SetServiceMutualTLSResponse, error) {
	m.calls, m.enabled = append(m.calls, "set "+req.GetServiceId()), req.GetEnabled()
	return &gateonv1.SetServiceMutualTLSResponse{CaCertificatePem: "CA"}, m.err
}

func (m *mtlsRPCs) IssueServiceInstanceCertificate(_ context.Context, req *gateonv1.IssueServiceInstanceCertificateRequest) (*gateonv1.IssueServiceInstanceCertificateResponse, error) {
	m.calls = append(m.calls, "issue "+req.GetServiceId()+" "+req.GetInstance())
	return &gateonv1.IssueServiceInstanceCertificateResponse{PrivateKeyPem: "KEY"}, m.err
}

func (m *mtlsRPCs) RevokeServiceInstanceCertificate(_ context.Context, req *gateonv1.RevokeServiceInstanceCertificateRequest) (*gateonv1.RevokeServiceInstanceCertificateResponse, error) {
	m.calls = append(m.calls, "revoke "+req.GetServiceId()+" "+req.GetSerial())
	return &gateonv1.RevokeServiceInstanceCertificateResponse{}, m.err
}

func (m *mtlsRPCs) ListServiceInstanceCertificates(_ context.Context, req *gateonv1.ListServiceInstanceCertificatesRequest) (*gateonv1.ListServiceInstanceCertificatesResponse, error) {
	m.calls = append(m.calls, "list "+req.GetServiceId())
	return &gateonv1.ListServiceInstanceCertificatesResponse{MutualTls: true}, m.err
}

func serveMTLS(svc ServiceMTLSAPI, role, method, path, body string) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	registerServiceMTLSHandlers(mux, svc)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), middleware.UserContextKey,
		&auth.Claims{ID: "u-" + role, Username: role, Role: role}))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

// TestServiceMTLSRESTReachesTheSameMethods the RPCs call, with the service
// from the path and the dashboard's field names in both directions.
func TestServiceMTLSRESTReachesTheSameMethods(t *testing.T) {
	m := &mtlsRPCs{}
	for _, c := range []struct{ method, path, body, want string }{
		{http.MethodPut, "/v1/services/api/mtls", `{"enabled":true}`, `"caCertificatePem":"CA"`},
		{http.MethodPost, "/v1/services/api/certificates", `{"instance":"10.0.0.12:8080"}`, `"privateKeyPem":"KEY"`},
		{http.MethodDelete, "/v1/services/api/certificates/ab12", "", `{`},
		{http.MethodGet, "/v1/services/api/certificates", "", `"mutualTls":true`},
	} {
		rr := serveMTLS(m, auth.RoleAdmin, c.method, c.path, c.body)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), c.want) {
			t.Fatalf("%s %s: %d %s", c.method, c.path, rr.Code, rr.Body)
		}
	}
	want := []string{"set api", "issue api 10.0.0.12:8080", "revoke api ab12", "list api"}
	if strings.Join(m.calls, ",") != strings.Join(want, ",") || !m.enabled {
		t.Fatalf("calls %v enabled %v", m.calls, m.enabled)
	}
}

// TestServiceMTLSRESTRefusesAViewerAndKeepsTheRefusal.
func TestServiceMTLSRESTRefusesAViewerAndKeepsTheRefusal(t *testing.T) {
	m := &mtlsRPCs{}
	if rr := serveMTLS(m, auth.RoleViewer, http.MethodPut, "/v1/services/api/mtls", `{"enabled":true}`); rr.Code != http.StatusForbidden {
		t.Fatalf("viewer set: %d", rr.Code)
	}
	if rr := serveMTLS(m, auth.RoleViewer, http.MethodPost, "/v1/services/api/certificates", `{}`); rr.Code != http.StatusForbidden {
		t.Fatalf("viewer issue: %d", rr.Code)
	}
	if len(m.calls) != 0 {
		t.Fatalf("a viewer reached %v", m.calls)
	}
	m.err = status.Error(codes.NotFound, "not found: service api")
	if rr := serveMTLS(m, auth.RoleAdmin, http.MethodDelete, "/v1/services/api/certificates/ff", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("not found: %d", rr.Code)
	}
}
