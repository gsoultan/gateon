// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/domain/publish"
	"github.com/gsoultan/gateon/internal/managedcert"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// TestPublishRefusesAViewerBeforePlanning: a viewer may not create what a
// publish creates, so neither RPC reaches the publish service (which this
// ApiService does not even have the stores for).
func TestPublishRefusesAViewerBeforePlanning(t *testing.T) {
	s := &ApiService{}
	ctx := withRole(auth.RoleViewer)
	if _, err := s.PlanPublish(ctx, &gateonv1.PlanPublishRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("PlanPublish as viewer: %v", err)
	}
	if _, err := s.Publish(ctx, &gateonv1.ApplyPublishRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("Publish as viewer: %v", err)
	}
	if _, err := s.Publish(context.Background(), &gateonv1.ApplyPublishRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("Publish with no caller: %v", err)
	}
}

// TestPublishNeedsWriteOnEverythingItCreates: an operator holds write on
// every resource a publish touches, and so may publish.
func TestPublishNeedsWriteOnEverythingItCreates(t *testing.T) {
	s := &ApiService{}
	if err := s.requirePublisher(withRole(auth.RoleOperator)); err != nil {
		t.Fatalf("operator: %v", err)
	}
	if err := s.requirePublisher(withRole(auth.RoleAdmin)); err != nil {
		t.Fatalf("admin: %v", err)
	}
}

// TestPublishAddingAClientAuthorityNeedsAnAdmin: client_authorities is a
// Boundary field; an operator who can publish must not add one through it.
func TestPublishAddingAClientAuthorityNeedsAnAdmin(t *testing.T) {
	s := &ApiService{}
	adds := &gateonv1.PublishPlan{Steps: []*gateonv1.PublishStep{
		{Kind: "route", Action: "create"},
		{Kind: "client_authority", Action: "create"},
	}}
	reuses := &gateonv1.PublishPlan{Steps: []*gateonv1.PublishStep{
		{Kind: "client_authority", Action: "reuse"},
	}}
	if err := s.authorizePlan(withRole(auth.RoleOperator), adds); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("operator adding an authority: %v", err)
	}
	if err := s.authorizePlan(withRole(auth.RoleAdmin), adds); err != nil {
		t.Fatalf("admin adding an authority: %v", err)
	}
	if err := s.authorizePlan(withRole(auth.RoleOperator), reuses); err != nil {
		t.Fatalf("operator reusing an authority: %v", err)
	}
}

// TestPublishErrorsKeepTheirMeaning: each refusal reaches REST and gRPC as
// the status a caller can act on.
func TestPublishErrorsKeepTheirMeaning(t *testing.T) {
	for err, want := range map[error]codes.Code{
		fmt.Errorf("%w: host is empty", publish.ErrInvalidRequest): codes.InvalidArgument,
		publish.ErrPlanChanged:  codes.FailedPrecondition,
		publish.ErrBlocked:      codes.FailedPrecondition,
		publish.ErrBusy:         codes.ResourceExhausted,
		errors.New("disk full"): codes.Internal,
	} {
		if got := status.Code(publishStatus(err)); got != want {
			t.Errorf("%v: %v, want %v", err, got, want)
		}
	}
	if publishStatus(nil) != nil {
		t.Error("nil became an error")
	}
}

// TestPublishAuditNamesWhatWasCreated: the audit entry lists every object
// and its outcome.
func TestPublishAuditNamesWhatWasCreated(t *testing.T) {
	got := describePublish("app.example.com", &gateonv1.PublishResult{Ok: true, Steps: []*gateonv1.PublishStep{
		{Kind: "route", Name: "app.example.com", Id: "r1", Outcome: "created"},
		{Kind: "certificate", Name: "app.example.com", Id: "c1", Outcome: "created"},
	}})
	for _, want := range []string{"app.example.com", `route "app.example.com" (r1) created`, "certificate"} {
		if !strings.Contains(got, want) {
			t.Errorf("audit %q lacks %q", got, want)
		}
	}
}

// TestRouteSaveRunsTheAutomaticCertificate: UpdateRoute reaches the
// certificate step, so a route set to Automatic whose rule names no host is
// refused with the reason rather than saved without a certificate.
func TestRouteSaveRunsTheAutomaticCertificate(t *testing.T) {
	rts := &rtStore{}
	s := &ApiService{Routes: rts, Invalidator: noopInvalidator{}}
	_, err := s.UpdateRoute(withRole(auth.RoleAdmin), &gateonv1.UpdateRouteRequest{Route: &gateonv1.Route{
		ServiceId: "svc-1", Rule: "PathPrefix(`/api`)",
		Tls: &gateonv1.RouteTLSConfig{CertificateSource: gateonv1.CertificateSource_CERTIFICATE_SOURCE_AUTO},
	}})
	if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), "names one host") {
		t.Fatalf("err = %v", err)
	}
	if len(rts.routes) != 0 {
		t.Fatal("the route was stored")
	}
}

// TestAutomaticCertificateNeedsTheRightToAddOne: a viewer, or a save with no
// caller, may not obtain a certificate through a route.
func TestAutomaticCertificateNeedsTheRightToAddOne(t *testing.T) {
	s := &ApiService{}
	if err := s.requireCertificateWriter(withRole(auth.RoleViewer)); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer: %v", err)
	}
	if err := s.requireCertificateWriter(context.Background()); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("no caller: %v", err)
	}
	if err := s.requireCertificateWriter(withRole(auth.RoleOperator)); err != nil {
		t.Fatalf("operator: %v", err)
	}
}

// TestManagedCertificatesBeforeSetup answer an empty page, with the size
// bounded, rather than failing.
func TestManagedCertificatesBeforeSetup(t *testing.T) {
	res, err := (&ApiService{}).ListManagedCertificates(context.Background(),
		&gateonv1.ListManagedCertificatesRequest{Page: -3, PageSize: 10000})
	if err != nil || len(res.GetCertificates()) != 0 || res.GetPage() != 0 || res.GetPageSize() != 100 {
		t.Fatalf("%v, %v", res, err)
	}
}

// TestManagedCertificateCarriesNoKey and names the entry routes use.
func TestManagedCertificateCarriesNoKey(t *testing.T) {
	got := managedCertificateOf(managedcert.Certificate{ID: "abc", Hosts: []string{"app.example.com"},
		Issuer: managedcert.IssuerCloudflareOriginCA, KeyPEM: "-----BEGIN PRIVATE KEY-----", NotAfter: time.Unix(0, 0)})
	if got.GetCertificateId() != "managed-abc" || got.GetNotAfter() != "1970-01-01T00:00:00Z" || got.GetLastAttemptAt() != "" {
		t.Fatalf("%v", got)
	}
	if strings.Contains(got.String(), "PRIVATE") {
		t.Fatal("the key reached the response")
	}
}
