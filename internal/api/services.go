// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/authz/routebind"
	"github.com/gsoultan/gateon/internal/domain/service"
	"github.com/gsoultan/gateon/internal/domain/servicemtls"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/servicetrust"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *ApiService) ListServices(ctx context.Context, req *gateonv1.ListServicesRequest) (*gateonv1.ListServicesResponse, error) {
	if s.Services == nil {
		return &gateonv1.ListServicesResponse{Services: nil}, nil
	}
	page, size := listPage(req.GetPage(), req.GetPageSize())
	svcs, total := s.Services.ListPaginated(ctx, page, size, req.GetSearch())
	return &gateonv1.ListServicesResponse{Services: svcs, TotalCount: total, Page: page, PageSize: size}, nil
}

func (s *ApiService) UpdateService(ctx context.Context, req *gateonv1.UpdateServiceRequest) (*gateonv1.UpdateServiceResponse, error) {
	if s.Services == nil || req == nil || req.Service == nil {
		return &gateonv1.UpdateServiceResponse{Success: false}, nil
	}
	// Through the domain service, as the REST handler: a service that arrived
	// without an id is given one, where stored directly it sat under "" and
	// neither transport could delete it. See domain_services.go.
	if err := s.serviceService().SaveService(ctx, req.Service); err != nil {
		if errors.Is(err, service.ErrInvalidService) {
			return &gateonv1.UpdateServiceResponse{Success: false}, status.Error(codes.InvalidArgument, err.Error())
		}
		return &gateonv1.UpdateServiceResponse{Success: false}, mapBindingRefusal(err)
	}
	s.logAudit(ctx, "update", "service", fmt.Sprintf("Updated service %s", req.Service.Id))
	return &gateonv1.UpdateServiceResponse{Success: true}, nil
}

func (s *ApiService) DeleteService(ctx context.Context, req *gateonv1.DeleteServiceRequest) (*gateonv1.DeleteServiceResponse, error) {
	if s.Services == nil || s.Routes == nil || req == nil || req.Id == "" {
		return &gateonv1.DeleteServiceResponse{Success: false}, nil
	}
	// Through the domain service, as the REST handler. This used to clear the
	// service id from every route naming it and then invalidate with the
	// predicate `r.ServiceId == id` -- evaluated against routes that no longer
	// carried the id, so nothing was invalidated and each route's cached proxy
	// kept forwarding to the deleted service's backends. The domain service
	// invalidates the routes it changed, by id.
	if err := s.serviceService().DeleteService(ctx, req.Id); err != nil {
		return &gateonv1.DeleteServiceResponse{Success: false}, err
	}
	s.logAudit(ctx, "delete", "service", fmt.Sprintf("Deleted service %s", req.Id))
	return &gateonv1.DeleteServiceResponse{Success: true}, nil
}

// serviceTrust is the gateway's private CAs, or nil before first-run setup.
func (s *ApiService) serviceTrust() *servicetrust.Trust {
	if !auth.Available(s.Auth) {
		return nil
	}
	return s.Auth.ServiceTrust()
}

// serviceMTLS is mutual TLS to services (ADR 0115, phase 2). It holds no
// state of its own, so it is built per call.
func (s *ApiService) serviceMTLS() *servicemtls.Service {
	return servicemtls.New(servicemtls.Deps{
		Services: s.serviceService(),
		Trust:    s.serviceTrust,
		Certs: func() *managedcert.Store {
			if !auth.Available(s.Auth) {
				return nil
			}
			return s.Auth.ManagedCertificates()
		},
		ClientDir: managedcert.Dir(), TrustDir: servicetrust.Dir(),
	})
}

// requireTrustWriter: changing a service's mutual TLS writes the service and
// creates or signs certificates, so the caller must be allowed both by hand.
func (s *ApiService) requireTrustWriter(ctx context.Context) (*auth.Claims, error) {
	claims, _ := callerClaims(ctx)
	if claims == nil || !auth.Allowed(ctx, claims.Role, auth.ActionWrite, auth.ResourceServices) ||
		!auth.Allowed(ctx, claims.Role, auth.ActionWrite, auth.ResourceCerts) {
		return nil, status.Error(codes.PermissionDenied, "mutual TLS to a service needs write access to services and certificates")
	}
	return claims, nil
}

// SetServiceMutualTLS turns presenting the gateway's certificate to a
// service on or off.
func (s *ApiService) SetServiceMutualTLS(ctx context.Context, req *gateonv1.SetServiceMutualTLSRequest) (*gateonv1.SetServiceMutualTLSResponse, error) {
	if _, err := s.requireTrustWriter(ctx); err != nil {
		return nil, err
	}
	out := &gateonv1.SetServiceMutualTLSResponse{}
	var err error
	if req.GetEnabled() {
		out.Service, out.CaCertificatePem, err = s.serviceMTLS().Enable(ctx, req.GetServiceId())
	} else {
		out.Service, err = s.serviceMTLS().Disable(ctx, req.GetServiceId())
	}
	if err != nil {
		return nil, mtlsStatus(err)
	}
	s.logAudit(ctx, "update", "service", fmt.Sprintf("Set mutual TLS of service %s to %t", req.GetServiceId(), req.GetEnabled()))
	return out, nil
}

// IssueServiceInstanceCertificate signs a certificate for one of a
// service's instances. The key is in the response and nowhere else; the
// audit entry names the certificate by its fingerprint.
func (s *ApiService) IssueServiceInstanceCertificate(ctx context.Context, req *gateonv1.IssueServiceInstanceCertificateRequest) (*gateonv1.IssueServiceInstanceCertificateResponse, error) {
	claims, err := s.requireTrustWriter(ctx)
	if err != nil {
		return nil, err
	}
	issued, caPEM, err := s.serviceMTLS().Issue(ctx, req.GetServiceId(), req.GetInstance(), claims.Username)
	if err != nil {
		return nil, mtlsStatus(err)
	}
	s.logAudit(ctx, "create", "service_certificate", fmt.Sprintf("Issued certificate %s (sha256 %s) to instance %q of service %s",
		issued.Serial.Text(16), issued.Fingerprint, req.GetInstance(), req.GetServiceId()))
	return &gateonv1.IssueServiceInstanceCertificateResponse{
		Certificate: &gateonv1.ServiceInstanceCertificate{Serial: issued.Serial.Text(16), ServiceId: req.GetServiceId(),
			Instance: req.GetInstance(), Fingerprint: issued.Fingerprint, NotAfter: rfc3339(issued.NotAfter),
			IssuedAt: rfc3339(time.Now()), IssuedBy: claims.Username},
		CertificatePem: issued.CertPEM, PrivateKeyPem: issued.KeyPEM, CaCertificatePem: caPEM,
	}, nil
}

// RevokeServiceInstanceCertificate revokes one of a service's instance
// certificates.
func (s *ApiService) RevokeServiceInstanceCertificate(ctx context.Context, req *gateonv1.RevokeServiceInstanceCertificateRequest) (*gateonv1.RevokeServiceInstanceCertificateResponse, error) {
	if _, err := s.requireTrustWriter(ctx); err != nil {
		return nil, err
	}
	got, err := s.serviceMTLS().Revoke(ctx, req.GetServiceId(), req.GetSerial())
	if err != nil {
		return nil, mtlsStatus(err)
	}
	s.logAudit(ctx, "delete", "service_certificate", fmt.Sprintf("Revoked certificate %s (sha256 %s) of instance %q of service %s",
		got.Serial, got.Fingerprint, got.Instance, req.GetServiceId()))
	return &gateonv1.RevokeServiceInstanceCertificateResponse{Certificate: instanceCertificateOf(got)}, nil
}

// ListServiceInstanceCertificates lists a service's instance certificates,
// without keys, and whether it uses mutual TLS.
func (s *ApiService) ListServiceInstanceCertificates(ctx context.Context, req *gateonv1.ListServiceInstanceCertificatesRequest) (*gateonv1.ListServiceInstanceCertificatesResponse, error) {
	size := req.GetPageSize()
	if size <= 0 || size > servicetrust.MaxPageSize {
		size = servicetrust.MaxPageSize
	}
	page := max(req.GetPage(), 0)
	l, err := s.serviceMTLS().List(ctx, req.GetServiceId(), int(page), int(size))
	if err != nil {
		return nil, mtlsStatus(err)
	}
	out := &gateonv1.ListServiceInstanceCertificatesResponse{TotalCount: int32(min(l.Total, math.MaxInt32)),
		Page: page, PageSize: size, MutualTls: l.MutualTLS, CaCertificatePem: l.CAPEM}
	for _, c := range l.Certificates {
		out.Certificates = append(out.Certificates, instanceCertificateOf(c))
	}
	return out, nil
}

func instanceCertificateOf(c servicetrust.Instance) *gateonv1.ServiceInstanceCertificate {
	return &gateonv1.ServiceInstanceCertificate{Serial: c.Serial, ServiceId: c.ServiceID, Instance: c.Instance,
		Fingerprint: c.Fingerprint, NotAfter: rfc3339(c.NotAfter), IssuedAt: rfc3339(c.IssuedAt),
		IssuedBy: c.IssuedBy, RevokedAt: rfc3339(c.RevokedAt)}
}

// mtlsStatus maps the operations' errors to status codes. The messages are
// ours and say what to change; an unexpected error is not shown.
func mtlsStatus(err error) error {
	switch {
	case errors.Is(err, servicemtls.ErrInvalid), errors.Is(err, service.ErrInvalidService):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, servicemtls.ErrNotFound), errors.Is(err, servicetrust.ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, servicemtls.ErrUnavailable), errors.Is(err, servicetrust.ErrNoEncryptionKey):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, servicetrust.ErrTooMany), errors.Is(err, servicetrust.ErrTooManyRevoked):
		return status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, routebind.ErrRequiresAdmin):
		return mapBindingRefusal(err)
	default:
		logger.L.LogError("mutual TLS to a service failed", "error", err)
		return status.Error(codes.Internal, "mutual TLS to the service failed; the gateway's log has the reason")
	}
}
