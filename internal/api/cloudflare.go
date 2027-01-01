// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/domain/publish"
	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/servicetrust"

	"github.com/gsoultan/gateon/internal/cloudflare"
	"github.com/gsoultan/gateon/internal/telemetry"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

func (s *ApiService) GetCloudflareIPs(ctx context.Context, _ *gateonv1.GetCloudflareIPsRequest) (*gateonv1.GetCloudflareIPsResponse, error) {
	// Bound to the caller's request, so an operator who navigates away, or a
	// cancelled RPC, does not leave the fetch running to its timeout.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/ips", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build cloudflare ips request: %w", err)
	}
	client := http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch cloudflare ips: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cloudflare api returned status: %d", resp.StatusCode)
	}

	var cfResp struct {
		Result struct {
			IPv4CIDRs []string `json:"ipv4_cidrs"`
			IPv6CIDRs []string `json:"ipv6_cidrs"`
		} `json:"result"`
		Success bool `json:"success"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&cfResp); err != nil {
		return nil, fmt.Errorf("failed to decode cloudflare response: %w", err)
	}

	if !cfResp.Success {
		return nil, errors.New("cloudflare api reported failure")
	}

	return &gateonv1.GetCloudflareIPsResponse{
		Ipv4Cidrs: cfResp.Result.IPv4CIDRs,
		Ipv6Cidrs: cfResp.Result.IPv6CIDRs,
	}, nil
}

func getPublicIP(ctx context.Context) string {
	return telemetry.GetPublicIP(ctx)
}

func isCloudflareReachable() (bool, time.Duration) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", "1.1.1.1:53", 2*time.Second)
	if err != nil {
		return false, 0
	}
	defer conn.Close()
	return true, time.Since(start)
}

// TestCloudflareToken asks Cloudflare whether the saved API token is active
// (ADR 0115). A failure is an answer, not an error: the dashboard shows the
// message beside the token field.
func (s *ApiService) TestCloudflareToken(ctx context.Context, _ *gateonv1.TestCloudflareTokenRequest) (*gateonv1.TestCloudflareTokenResponse, error) {
	cf := s.liveGlobalConfig(ctx).GetCloudflare()
	if cf.GetApiToken() == "" {
		return &gateonv1.TestCloudflareTokenResponse{Message: "No Cloudflare API token is saved."}, nil
	}
	st, err := cloudflare.New(cf.GetApiToken()).VerifyToken(ctx, cf.GetAccountId())
	res := &gateonv1.TestCloudflareTokenResponse{Configured: true}
	switch {
	case err != nil:
		res.Message = err.Error()
	case !st.Active():
		res.Message = "Cloudflare says the token is " + st.Status + "."
	default:
		res.Ok = true
		res.Message = "Cloudflare accepted the token."
	}
	return res, nil
}

// publisher is the publish service, built once (ADR 0115).
func (s *ApiService) publisher() *publish.Service {
	s.publishOnce.Do(func() {
		cf := func() *cloudflare.Client {
			return cloudflare.FromConfig(s.liveGlobalConfig(s.Lifetime).GetCloudflare())
		}
		certs := func() *managedcert.Store {
			if !auth.Available(s.Auth) {
				return nil
			}
			return s.Auth.ManagedCertificates()
		}
		s.publishSvc = publish.New(publish.Deps{
			Routes: s.routeService(), Services: s.serviceService(), Middlewares: s.middlewareService(),
			TLSOptions: s.tlsOptionService(), Globals: s.Globals, Entrypoints: s.EntryPoints,
			Zones: publish.ZoneDetector{Cloudflare: cf}, Cloudflare: cf, Certs: certs,
			Issuer: managedcert.ByIssuer{
				managedcert.IssuerCloudflareOriginCA: managedcert.OriginCAIssuer{Cloudflare: cf},
				managedcert.IssuerACMEDNS01:          managedcert.ACMEDNS01Issuer{Cloudflare: cf, Account: s.acmeAccount()},
				managedcert.IssuerGateonOriginPull:   servicetrust.OriginPullIssuer{Trust: s.serviceTrust, Cloudflare: cf},
			},
			OriginPull:    servicetrust.OriginPullFiles{Trust: s.serviceTrust, Dir: servicetrust.Dir()},
			CertDir:       managedcert.Dir(),
			PublicAddress: getPublicIP, InvalidateTLS: s.invalidator().InvalidateTLS, WarmACME: s.warmACME,
			MutualTLS: func(ctx context.Context, serviceID string) error {
				_, _, err := s.serviceMTLS().Enable(ctx, serviceID)
				return err
			},
		})
	})
	return s.publishSvc
}

// publishResources are what a publish writes; the caller must be allowed to
// write every one, so publishing cannot build what its caller could not
// have built by hand.
var publishResources = []auth.Resource{auth.ResourceRoutes, auth.ResourceServices, auth.ResourceMiddlewares,
	auth.ResourceTLSOptions, auth.ResourceCerts, auth.ResourceGlobal}

func (s *ApiService) requirePublisher(ctx context.Context) error {
	claims, _ := callerClaims(ctx)
	if claims == nil {
		return status.Error(codes.PermissionDenied, "publishing needs a signed-in caller")
	}
	for _, r := range publishResources {
		if !auth.Allowed(ctx, claims.Role, auth.ActionWrite, r) {
			return status.Errorf(codes.PermissionDenied, "publishing needs write access to %s", r)
		}
	}
	return nil
}

// RouteCertificates is what the route save runs to obtain an automatic
// certificate (ADR 0115, section 2a), on every transport and config import.
func (s *ApiService) RouteCertificates() publish.RouteCertificates {
	return publish.RouteCertificates{Publisher: s.publisher, Authorize: s.requireCertificateWriter}
}

// requireCertificateWriter: an automatic certificate is a certificate and an
// entry in the global settings, so whoever saves the route must be allowed
// to add both by hand.
func (s *ApiService) requireCertificateWriter(ctx context.Context) error {
	claims, _ := callerClaims(ctx)
	if claims == nil || !auth.Allowed(ctx, claims.Role, auth.ActionWrite, auth.ResourceCerts) ||
		!auth.Allowed(ctx, claims.Role, auth.ActionWrite, auth.ResourceGlobal) {
		return status.Error(codes.PermissionDenied, "an automatic certificate needs write access to certificates and settings")
	}
	return nil
}

// PlanPublish says what publishing an app would create, and changes nothing.
func (s *ApiService) PlanPublish(ctx context.Context, req *gateonv1.PlanPublishRequest) (*gateonv1.PublishPlan, error) {
	if err := s.requirePublisher(ctx); err != nil {
		return nil, err
	}
	p, err := s.publisher().Plan(ctx, req.GetRequest())
	return p, publishStatus(err)
}

// Publish creates what the reviewed plan said, or nothing. A plan that adds
// the Cloudflare origin-pull client authority changes whom the gateway
// trusts, which only an administrator may do (ADR 0040).
func (s *ApiService) Publish(ctx context.Context, req *gateonv1.ApplyPublishRequest) (*gateonv1.PublishResult, error) {
	if err := s.requirePublisher(ctx); err != nil {
		return nil, err
	}
	plan, err := s.publisher().Plan(ctx, req.GetRequest())
	if err != nil {
		return nil, publishStatus(err)
	}
	if err := s.authorizePlan(ctx, plan); err != nil {
		return nil, err
	}
	res, err := s.publisher().Apply(ctx, req.GetRequest(), req.GetPlanHash())
	if err != nil {
		return nil, publishStatus(err)
	}
	s.logAudit(ctx, "create", "publish", describePublish(req.GetRequest().GetHost(), res))
	return res, nil
}

// authorizePlan refuses a plan that adds a client authority unless the
// caller is an administrator: client_authorities is a Boundary field
// (ADR 0040), and publishing must not be a way around that.
func (s *ApiService) authorizePlan(ctx context.Context, p *gateonv1.PublishPlan) error {
	if !addsAuthority(p) {
		return nil
	}
	if err := s.requireAdmin(ctx); err != nil {
		return status.Error(codes.PermissionDenied,
			"accepting only Cloudflare adds a client authority the first time, which needs an administrator")
	}
	return nil
}

func addsAuthority(p *gateonv1.PublishPlan) bool {
	for _, st := range p.GetSteps() {
		if st.GetKind() == "client_authority" && st.GetAction() == "create" {
			return true
		}
	}
	return false
}

// describePublish is the audit entry: every object created and what became
// of it, never key material.
func describePublish(host string, res *gateonv1.PublishResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Published %s: ok=%t rolled_back=%t", host, res.GetOk(), res.GetRolledBack())
	for _, st := range res.GetSteps() {
		if st.GetKind() == "" {
			continue
		}
		fmt.Fprintf(&b, "; %s %q (%s) %s", st.GetKind(), st.GetName(), st.GetId(), st.GetOutcome())
	}
	if res.GetError() != "" {
		b.WriteString("; error: " + res.GetError())
	}
	return b.String()
}

// isPublishError reports an error from the publish service, which a route
// save returns when its automatic certificate could not be obtained.
func isPublishError(err error) bool {
	return errors.Is(err, publish.ErrInvalidRequest) || errors.Is(err, publish.ErrBusy) ||
		errors.Is(err, publish.ErrPlanChanged) || errors.Is(err, publish.ErrBlocked)
}

func publishStatus(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, publish.ErrInvalidRequest):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, publish.ErrPlanChanged), errors.Is(err, publish.ErrBlocked):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, publish.ErrBusy):
		return status.Error(codes.ResourceExhausted, err.Error())
	default:
		return status.Error(codes.Internal, "publishing failed: "+err.Error())
	}
}

// acmeAccount is the gateway's ACME account, from the TLS manager.
func (s *ApiService) acmeAccount() func(context.Context) (managedcert.ACMEAccount, error) {
	return managedcert.AccountFrom(func() managedcert.AccountSource {
		m, _ := s.TLSManager.(managedcert.AccountSource)
		return m
	})
}

// warmACME obtains host's Let's Encrypt certificate now, through the same
// autocert path a first visit would take, inside ctx's deadline.
func (s *ApiService) warmACME(ctx context.Context, host string) error {
	if s.TLSManager == nil {
		return errors.New("TLS is not running")
	}
	hello := &tls.ClientHelloInfo{ServerName: host, SupportedProtos: []string{"h2", "http/1.1"},
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		SupportedCurves:  []tls.CurveID{tls.CurveP256}, CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256},
		SupportedVersions: []uint16{tls.VersionTLS13}}
	done := make(chan error, 1)
	go func() {
		_, err := s.TLSManager.GetCertificate(hello)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ListManagedCertificates lists the certificates the gateway obtained
// itself, soonest renewal first, without their keys.
func (s *ApiService) ListManagedCertificates(ctx context.Context, req *gateonv1.ListManagedCertificatesRequest) (*gateonv1.ListManagedCertificatesResponse, error) {
	size := req.GetPageSize()
	if size <= 0 || size > managedcert.MaxPageSize {
		size = managedcert.MaxPageSize
	}
	page := max(req.GetPage(), 0)
	out := &gateonv1.ListManagedCertificatesResponse{Page: page, PageSize: size}
	if !auth.Available(s.Auth) {
		return out, nil
	}
	store := s.Auth.ManagedCertificates()
	if store == nil {
		return out, nil
	}
	list, total, err := store.List(ctx, int(page), int(size))
	if err != nil {
		return nil, status.Error(codes.Internal, "the managed certificates could not be read")
	}
	out.TotalCount = int32(min(total, math.MaxInt32))
	for _, c := range list {
		out.Certificates = append(out.Certificates, managedCertificateOf(c))
	}
	return out, nil
}

func managedCertificateOf(c managedcert.Certificate) *gateonv1.ManagedCertificate {
	return &gateonv1.ManagedCertificate{Id: c.ID, Hosts: c.Hosts, Issuer: string(c.Issuer), KeyType: c.KeyType,
		NotAfter: rfc3339(c.NotAfter), RenewAfter: rfc3339(c.RenewAfter), LastError: c.LastError,
		LastAttemptAt: rfc3339(c.LastAttemptAt), CertificateId: publish.ManagedCertificateID(c.ID)}
}

func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
