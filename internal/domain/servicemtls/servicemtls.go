// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package servicemtls turns mutual TLS to a service on and off, and issues
// and revokes the certificates its instances present (ADR 0115, phase 2).
// It is the one place that writes a service's backend TLS for it, so every
// transport (REST, gRPC, the dashboard) does the same thing.
package servicemtls

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/gsoultan/gateon/internal/domain/service"
	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/servicetrust"
	"github.com/gsoultan/gateon/internal/tls/serviceca"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// Errors a transport maps to a refusal; servicetrust's errors pass through.
var (
	// ErrInvalid is a request that cannot be carried out as asked.
	ErrInvalid = errors.New("invalid mutual TLS request")
	// ErrNotFound is a service, or a certificate of that service, that does
	// not exist.
	ErrNotFound = errors.New("not found")
	// ErrUnavailable is any request before first-run setup.
	ErrUnavailable = errors.New("mutual TLS to services is available once the gateway is set up")
)

// Deps are what the operations need.
type Deps struct {
	Services service.Service
	// Trust and Certs return nil before first-run setup.
	Trust func() *servicetrust.Trust
	Certs func() *managedcert.Store
	// ClientDir is where the gateway's client certificate is written
	// (managedcert.Dir()); TrustDir is where the CA and its revocation list
	// are (servicetrust.Dir()).
	ClientDir string
	TrustDir  string
}

// Service carries out the operations. It is safe for concurrent use.
type Service struct{ d Deps }

// New returns the operations over d.
func New(d Deps) *Service { return &Service{d: d} }

// Enable makes the service present the gateway's certificate and check
// each instance against the service CA and its revocation list, creating
// the CA and the certificate the first time, and switches plaintext targets
// to TLS. It returns the saved service and the CA certificate each instance
// installs.
func (s *Service) Enable(ctx context.Context, serviceID string) (*gateonv1.Service, string, error) {
	svc, trust, err := s.load(ctx, serviceID)
	if err != nil {
		return nil, "", err
	}
	if n := len(svc.GetTlsClientConfig().GetCertIdentities()); n > 0 {
		return nil, "", fmt.Errorf("%w: this service chooses its client certificate by host or header "+
			"(%d identities); remove them before turning on mutual TLS", ErrInvalid, n)
	}
	client, err := servicetrust.EnsureClient(ctx, trust, s.d.Certs())
	if err != nil {
		return nil, "", err
	}
	clientFiles, err := managedcert.WriteFiles(s.d.ClientDir, client)
	if err != nil {
		return nil, "", err
	}
	caPEM, files, err := s.writeTrust(ctx, trust)
	if err != nil {
		return nil, "", err
	}
	cfg := svc.GetTlsClientConfig()
	if cfg == nil {
		cfg = &gateonv1.TlsClientConfig{}
	}
	cfg.Enabled, cfg.SkipVerify = true, false
	cfg.CertFile, cfg.KeyFile = clientFiles.CertPath, clientFiles.KeyPath
	cfg.CaFile, cfg.CrlFile = files.CAPath, files.CRLPath
	cfg.CertSelectionStrategy = gateonv1.TlsClientCertSelectionStrategy_TLS_CLIENT_CERT_SELECTION_STRATEGY_STATIC
	svc.TlsClientConfig = cfg
	for _, t := range svc.GetWeightedTargets() {
		toTLS(t)
	}
	if err := s.d.Services.SaveService(ctx, svc); err != nil {
		return nil, "", err
	}
	return svc, caPEM, nil
}

// Disable stops presenting the gateway's certificate to the service. Its
// instances are still checked against the service CA, because they still
// serve the certificates it signed; going back to plaintext is a change to
// the targets, which the operator makes.
func (s *Service) Disable(ctx context.Context, serviceID string) (*gateonv1.Service, error) {
	svc, _, err := s.load(ctx, serviceID)
	if err != nil {
		return nil, err
	}
	if !s.Enabled(svc) {
		return svc, nil
	}
	svc.TlsClientConfig.CertFile, svc.TlsClientConfig.KeyFile = "", ""
	if err := s.d.Services.SaveService(ctx, svc); err != nil {
		return nil, err
	}
	return svc, nil
}

// Enabled reports whether svc presents the gateway's certificate.
func (s *Service) Enabled(svc *gateonv1.Service) bool {
	cfg := svc.GetTlsClientConfig()
	want := managedcert.FilesOf(s.d.ClientDir, servicetrust.ClientCertID)
	return cfg.GetEnabled() && cfg.GetCertFile() == want.CertPath && cfg.GetKeyFile() == want.KeyPath
}

// Issue signs a certificate for one of the service's instances, records
// it as issued by user, and writes the CA files on this node. It returns
// the certificate with its key, which the gateway does not keep, and the
// CA certificate.
func (s *Service) Issue(ctx context.Context, serviceID, instance, user string) (serviceca.Issued, string, error) {
	svc, trust, err := s.load(ctx, serviceID)
	if err != nil {
		return serviceca.Issued{}, "", err
	}
	if !isTarget(svc, instance) {
		return serviceca.Issued{}, "", fmt.Errorf("%w: %q is not one of this service's targets", ErrInvalid, instance)
	}
	issued, err := trust.IssueInstance(ctx, svc.GetId(), instance, user)
	if err != nil {
		return serviceca.Issued{}, "", err
	}
	caPEM, _, err := s.writeTrust(ctx, trust)
	return issued, caPEM, err
}

// Revoke revokes one of the service's instance certificates and writes the
// new revocation list on this node at once; the other nodes write it within
// a minute.
func (s *Service) Revoke(ctx context.Context, serviceID, serial string) (servicetrust.Instance, error) {
	_, trust, err := s.load(ctx, serviceID)
	if err != nil {
		return servicetrust.Instance{}, err
	}
	got, err := trust.Get(ctx, serial)
	if errors.Is(err, servicetrust.ErrNotFound) || (err == nil && got.ServiceID != serviceID) {
		return servicetrust.Instance{}, fmt.Errorf("%w: certificate %s of service %s", ErrNotFound, serial, serviceID)
	}
	if err != nil {
		return servicetrust.Instance{}, err
	}
	revoked, err := trust.Revoke(ctx, serial)
	if err != nil {
		return servicetrust.Instance{}, err
	}
	_, _, err = s.writeTrust(ctx, trust)
	return revoked, err
}

// Listing is one page of a service's instance certificates.
type Listing struct {
	Certificates []servicetrust.Instance
	Total        int
	MutualTLS    bool
	// CAPEM is "" until the CA exists.
	CAPEM string
}

// List returns a page (from 0) of the service's instance certificates.
func (s *Service) List(ctx context.Context, serviceID string, page, pageSize int) (Listing, error) {
	svc, trust, err := s.load(ctx, serviceID)
	if err != nil {
		return Listing{}, err
	}
	certs, total, err := trust.List(ctx, svc.GetId(), page, pageSize)
	if err != nil {
		return Listing{}, err
	}
	caPEM, _, _, err := trust.Existing(ctx)
	if err != nil {
		return Listing{}, err
	}
	return Listing{Certificates: certs, Total: total, MutualTLS: s.Enabled(svc), CAPEM: caPEM}, nil
}

func (s *Service) load(ctx context.Context, serviceID string) (*gateonv1.Service, *servicetrust.Trust, error) {
	var trust *servicetrust.Trust
	if s.d.Trust != nil {
		trust = s.d.Trust()
	}
	if trust == nil || s.d.Certs == nil || s.d.Certs() == nil {
		return nil, nil, ErrUnavailable
	}
	if serviceID == "" {
		return nil, nil, fmt.Errorf("%w: a service is required", ErrInvalid)
	}
	svc, ok := s.d.Services.GetService(ctx, serviceID)
	if !ok {
		return nil, nil, fmt.Errorf("%w: service %s", ErrNotFound, serviceID)
	}
	switch svc.GetBackendType() {
	case "tcp", "udp":
		return nil, nil, fmt.Errorf("%w: a %s service forwards bytes and has no backend TLS to add mutual TLS to",
			ErrInvalid, svc.GetBackendType())
	}
	return svc, trust, nil
}

// writeTrust writes the CA and its revocation list on this node, creating
// the CA the first time, and returns the CA certificate.
func (s *Service) writeTrust(ctx context.Context, trust *servicetrust.Trust) (string, servicetrust.Files, error) {
	caPEM, crlPEM, err := trust.CACertificate(ctx)
	if err != nil {
		return "", servicetrust.Files{}, err
	}
	files, err := servicetrust.WriteFiles(s.d.TrustDir, caPEM, crlPEM)
	return caPEM, files, err
}

// toTLS switches a plaintext target to TLS: http to https, h2c to h2. A
// target already on TLS, or with no scheme, is left alone.
func toTLS(t *gateonv1.Target) {
	for plain, secure := range map[string]string{"http": "https", "h2c": "h2"} {
		if rest, ok := strings.CutPrefix(t.GetUrl(), plain+"://"); ok {
			t.Url = secure + "://" + rest
		}
		if t.GetProtocol() == plain {
			t.Protocol = secure
		}
	}
}

// isTarget reports whether instance names one of svc's targets, by host,
// so a certificate is only ever issued for an address the service sends to.
func isTarget(svc *gateonv1.Service, instance string) bool {
	host := serviceca.HostOf(instance)
	if host == "" {
		return false
	}
	for _, t := range svc.GetWeightedTargets() {
		if strings.EqualFold(targetHost(t.GetUrl()), host) {
			return true
		}
	}
	return false
}

func targetHost(raw string) string {
	if !strings.Contains(raw, "://") {
		raw = "tcp://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
