// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/domain/servicemtls"
	"github.com/gsoultan/gateon/internal/servicetrust"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// TestServiceMTLSChangesNeedWriteOnServicesAndCertificates: a viewer, or no
// caller, changes nothing, on every RPC that writes.
func TestServiceMTLSChangesNeedWriteOnServicesAndCertificates(t *testing.T) {
	s := &ApiService{}
	for _, ctx := range []context.Context{withRole(auth.RoleViewer), context.Background()} {
		if _, err := s.SetServiceMutualTLS(ctx, &gateonv1.SetServiceMutualTLSRequest{ServiceId: "a", Enabled: true}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("set: %v", err)
		}
		if _, err := s.IssueServiceInstanceCertificate(ctx, &gateonv1.IssueServiceInstanceCertificateRequest{ServiceId: "a"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("issue: %v", err)
		}
		if _, err := s.RevokeServiceInstanceCertificate(ctx, &gateonv1.RevokeServiceInstanceCertificateRequest{ServiceId: "a"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("revoke: %v", err)
		}
	}
	if _, err := s.requireTrustWriter(withRole(auth.RoleOperator)); err != nil {
		t.Fatalf("operator: %v", err)
	}
}

// TestServiceMTLSBeforeSetupIsARefusalNotAFailure.
func TestServiceMTLSBeforeSetupIsARefusalNotAFailure(t *testing.T) {
	s := &ApiService{}
	_, err := s.ListServiceInstanceCertificates(context.Background(), &gateonv1.ListServiceInstanceCertificatesRequest{ServiceId: "a"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("list before setup: %v", err)
	}
}

// TestServiceMTLSErrorsKeepTheirMeaning, and an unexpected one says nothing
// of its cause.
func TestServiceMTLSErrorsKeepTheirMeaning(t *testing.T) {
	for err, want := range map[error]codes.Code{
		fmt.Errorf("%w: not a target", servicemtls.ErrInvalid): codes.InvalidArgument,
		fmt.Errorf("%w: service x", servicemtls.ErrNotFound):   codes.NotFound,
		servicemtls.ErrUnavailable:                             codes.FailedPrecondition,
		servicetrust.ErrNoEncryptionKey:                        codes.FailedPrecondition,
		servicetrust.ErrTooMany:                                codes.ResourceExhausted,
		errors.New("open /var/lib/gateon/secret: denied"):      codes.Internal,
	} {
		got := mtlsStatus(err)
		if status.Code(got) != want {
			t.Fatalf("%v: %v, want %v", err, status.Code(got), want)
		}
		if want == codes.Internal && status.Convert(got).Message() == err.Error() {
			t.Fatal("an unexpected error reached the caller")
		}
	}
}
