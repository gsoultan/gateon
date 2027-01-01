// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"errors"
	"testing"

	"github.com/gsoultan/gateon/internal/managedcert"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

func autoRoute(host string) *gateonv1.Route {
	return &gateonv1.Route{Id: "rt1", Name: host, Type: "http", Rule: "Host(`" + host + "`)", ServiceId: "s1",
		Tls: &gateonv1.RouteTLSConfig{CertificateSource: srcAuto}}
}

// TestAutoRouteOnAProxiedCloudflareRecordGetsAnOriginCACertificate, and
// saving it again obtains nothing more.
func TestAutoRouteOnAProxiedCloudflareRecordGetsAnOriginCACertificate(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	e.zone.records["r1"] = cfRecord("app.example.com", "203.0.113.4", true)
	rt := autoRoute("app.example.com")
	finish, err := e.svc.PrepareRouteCertificate(ctx, rt)
	if err != nil {
		t.Fatal(err)
	}
	finish(ctx, true)
	ids := rt.GetTls().GetCertificateIds()
	if e.issuer.issued != 1 || len(ids) != 1 || !isManagedID(ids[0]) || rt.GetTls().GetAcmeEnabled() {
		t.Fatalf("issued %d, route tls %+v", e.issuer.issued, rt.GetTls())
	}
	if _, ok := e.globals.GetCertificate(ids[0]); !ok {
		t.Fatal("the route names a certificate the settings do not hold")
	}
	_ = e.routes.save(rt)
	if f, err := e.svc.PrepareRouteCertificate(ctx, rt); err != nil || f != nil || e.issuer.issued != 1 {
		t.Fatalf("saving again: finish %v, err %v, issued %d", f != nil, err, e.issuer.issued)
	}
}

// TestAutoRouteOffCloudflareUsesLetsEncrypt: with no token, AUTO is HTTP-01.
func TestAutoRouteOffCloudflareUsesLetsEncrypt(t *testing.T) {
	e := newEnv(t, false)
	rt := autoRoute("app.example.com")
	if _, err := e.svc.PrepareRouteCertificate(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	if !rt.GetTls().GetAcmeEnabled() || e.issuer.issued != 0 {
		t.Fatalf("route tls %+v, issued %d", rt.GetTls(), e.issuer.issued)
	}
}

// TestAutoRouteOnADNSOnlyRecordUsesLetsEncrypt: browsers reach the gateway
// directly, and do not trust the Origin CA, so the certificate is Let's
// Encrypt's, obtained over DNS-01 because the token can act on the zone.
func TestAutoRouteOnADNSOnlyRecordUsesLetsEncrypt(t *testing.T) {
	e := newEnv(t, true)
	e.zone.records["r1"] = cfRecord("app.example.com", "203.0.113.4", false)
	rt := autoRoute("app.example.com")
	if _, err := e.svc.PrepareRouteCertificate(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	if rt.GetTls().GetAcmeEnabled() || len(e.issuer.issuers) != 1 || e.issuer.issuers[0] != managedcert.IssuerACMEDNS01 {
		t.Fatalf("route tls %+v, issued by %v", rt.GetTls(), e.issuer.issuers)
	}
}

// TestARouteMovedFromHTTP01ToDNS01GetsItsCertificate: a route already on
// HTTP-01 is not "covered" when the operator asks for DNS-01; that was the
// shortcut for an unchanged save, and it would have kept the old source.
func TestARouteMovedFromHTTP01ToDNS01GetsItsCertificate(t *testing.T) {
	e := newEnv(t, true)
	rt := autoRoute("app.example.com")
	rt.Tls.AcmeEnabled = true
	rt.Tls.CertificateSource = gateonv1.CertificateSource_CERTIFICATE_SOURCE_ACME_DNS01_CLOUDFLARE
	if _, err := e.svc.PrepareRouteCertificate(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	if rt.GetTls().GetAcmeEnabled() || len(e.issuer.issuers) != 1 || e.issuer.issuers[0] != managedcert.IssuerACMEDNS01 {
		t.Fatalf("route tls %+v, issued by %v", rt.GetTls(), e.issuer.issuers)
	}
}

// TestAutoRouteThatIsNotSavedGivesTheCertificateBack: a failed save leaves
// no certificate behind, here or at Cloudflare.
func TestAutoRouteThatIsNotSavedGivesTheCertificateBack(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	e.zone.records["r1"] = cfRecord("app.example.com", "203.0.113.4", true)
	finish, err := e.svc.PrepareRouteCertificate(ctx, autoRoute("app.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	finish(ctx, false)
	if list, _, _ := e.certs.List(ctx, 0, 10); len(list) != 0 || len(e.issuer.revoked) != 1 ||
		len(e.globals.Get(ctx).GetTls().GetCertificates()) != 0 {
		t.Fatalf("left %d certificates, revoked %v", len(list), e.issuer.revoked)
	}
}

// TestAutoRouteWithANewHostReleasesTheOldCertificate once no other route
// uses it.
func TestAutoRouteWithANewHostReleasesTheOldCertificate(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	e.zone.records["r1"] = cfRecord("app.example.com", "203.0.113.4", true)
	second := cfRecord("new.example.com", "203.0.113.4", true)
	second.ID = "r2"
	e.zone.records["r2"] = second
	rt := autoRoute("app.example.com")
	finish, err := e.svc.PrepareRouteCertificate(ctx, rt)
	if err != nil {
		t.Fatal(err)
	}
	finish(ctx, true)
	_ = e.routes.save(rt)
	old := rt.GetTls().GetCertificateIds()[0]

	moved := autoRoute("new.example.com")
	moved.Tls.CertificateIds = []string{old}
	finish, err = e.svc.PrepareRouteCertificate(ctx, moved)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.routes.save(moved)
	finish(ctx, true)
	if e.issuer.issued != 2 || len(e.issuer.revoked) != 1 || moved.GetTls().GetCertificateIds()[0] == old {
		t.Fatalf("issued %d, revoked %v, ids %v", e.issuer.issued, e.issuer.revoked, moved.GetTls().GetCertificateIds())
	}
	if _, ok := e.globals.GetCertificate(old); ok {
		t.Fatal("the old certificate is still in the settings")
	}
}

// TestRouteCertificateRefusals: a rule with no single host cannot have an
// automatic certificate, and an unset source changes nothing.
func TestRouteCertificateRefusals(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	rt := autoRoute("app.example.com")
	rt.Rule = "PathPrefix(`/api`)"
	if _, err := e.svc.PrepareRouteCertificate(ctx, rt); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("no host: %v", err)
	}
	plain := &gateonv1.Route{Rule: "Host(`app.example.com`)", Tls: &gateonv1.RouteTLSConfig{CertificateIds: []string{"mine"}}}
	if f, err := e.svc.PrepareRouteCertificate(ctx, plain); f != nil || err != nil || plain.GetTls().GetCertificateIds()[0] != "mine" {
		t.Fatalf("unspecified: %v %v %v", f != nil, err, plain.GetTls())
	}
}

// TestACertificateAnotherRouteUsesIsKept when one route moves to a new host.
func TestACertificateAnotherRouteUsesIsKept(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	e.zone.records["r1"] = cfRecord("app.example.com", "203.0.113.4", true)
	rt := autoRoute("app.example.com")
	finish, err := e.svc.PrepareRouteCertificate(ctx, rt)
	if err != nil {
		t.Fatal(err)
	}
	finish(ctx, true)
	_ = e.routes.save(rt)
	cert := rt.GetTls().GetCertificateIds()[0]
	_ = e.routes.save(&gateonv1.Route{Id: "rt2", Name: "same host, other path", Rule: "Host(`app.example.com`)",
		Tls: &gateonv1.RouteTLSConfig{CertificateIds: []string{cert}}})

	moved := autoRoute("new.example.com")
	moved.Tls.CertificateIds = []string{cert}
	finish, err = e.svc.PrepareRouteCertificate(ctx, moved)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.routes.save(moved)
	finish(ctx, true)
	if len(e.issuer.revoked) != 0 {
		t.Fatalf("revoked %v, which rt2 still serves", e.issuer.revoked)
	}
	if _, ok := e.globals.GetCertificate(cert); !ok {
		t.Fatal("the shared certificate left the settings")
	}
}

// TestTheGatewaysClientCertificateIsNeverReleasedByARoute: a route that
// once named the gateway's own client certificate and no longer does leaves
// it in place, because services requiring mutual TLS present it.
func TestTheGatewaysClientCertificateIsNeverReleasedByARoute(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	client := sampleClientCert()
	if _, err := e.certs.AddOnce(ctx, client); err != nil {
		t.Fatal(err)
	}
	rt := &gateonv1.Route{Id: "rt1", Rule: "Host(`app.example.com`)",
		Tls: &gateonv1.RouteTLSConfig{CertificateIds: []string{managedCertPrefix + client.ID}}}
	_ = e.routes.save(rt)
	e.svc.releaseUnused(ctx, rt.GetTls().GetCertificateIds(), &gateonv1.Route{Id: "rt1"})
	if _, err := e.certs.Get(ctx, client.ID); err != nil {
		t.Fatalf("the client certificate was released: %v", err)
	}
}
