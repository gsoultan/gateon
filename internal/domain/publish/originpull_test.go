// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gsoultan/gateon/internal/managedcert"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

func optionNamed(e *env, name string) *gateonv1.TLSOption {
	for _, o := range e.opts.list(name) {
		if o.GetName() == name {
			return o
		}
	}
	return nil
}

func authority(e *env, id string) *gateonv1.ClientAuthority {
	for _, a := range e.globals.Get(context.Background()).GetTls().GetClientAuthorities() {
		if a.GetId() == id {
			return a
		}
	}
	return nil
}

func publishApp(t *testing.T, e *env, req *gateonv1.PublishRequest) *gateonv1.PublishResult {
	t.Helper()
	p := mustPlan(t, e, req)
	if len(p.GetBlockers()) != 0 {
		t.Fatalf("blockers %v", p.GetBlockers())
	}
	res, err := e.svc.Apply(context.Background(), req, p.GetPlanHash())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// With the gateway's origin-pull CA, a route that accepts only Cloudflare
// checks for a certificate signed by that CA and uploaded to the zone,
// which no other Cloudflare customer's zone presents. Before, it checked for
// the certificate Cloudflare presents for every customer.
func TestARouteBehindCloudflareChecksForTheZonesOwnCertificate(t *testing.T) {
	e := newEnv(t, true)
	pull := withZonePull(e)
	res := publishApp(t, e, appRequest())
	if !res.GetOk() {
		t.Fatalf("publish failed: %s", res.GetError())
	}
	opt := optionNamed(e, "publish-tls13-cloudflare-zone")
	if opt == nil || opt.GetClientAuthType() != "RequireAndVerifyClientCert" || !slices.Equal(opt.GetClientAuthorityIds(), []string{zoneAuthorityID}) {
		t.Fatalf("option %+v", opt)
	}
	rt, _ := e.routes.get(res.GetRouteId())
	if rt.GetTls().GetOptionId() != opt.GetId() {
		t.Fatal("the route does not use the zone's option")
	}
	if a := authority(e, zoneAuthorityID); a == nil || a.GetCaFile() != "/data/certs/service-trust/origin-pull-ca.crt" || pull.installed != 1 {
		t.Fatalf("authority %+v, installed %d", a, pull.installed)
	}
	if authority(e, originPullAuthorityID) != nil || optionNamed(e, "publish-tls13-cloudflare-only") != nil {
		t.Fatal("the shared origin-pull check was set up as well")
	}
	c, err := e.certs.Get(context.Background(), zoneCertPrefix+"z1")
	if err != nil || c.Issuer != managedcert.IssuerGateonOriginPull || c.ZoneID != "z1" || c.Hosts[0] != "example.com" {
		t.Fatalf("zone certificate %+v, %v", c, err)
	}
	if !e.zone.originPulls {
		t.Fatal("Authenticated Origin Pulls was not turned on")
	}

	// A second app in the zone reuses the zone's certificate.
	req := appRequest()
	req.Host = "api.example.com"
	if res := publishApp(t, e, req); !res.GetOk() {
		t.Fatal(res.GetError())
	}
	if n := countIssuer(e, managedcert.IssuerGateonOriginPull); n != 1 {
		t.Fatalf("the zone's certificate was uploaded %d times", n)
	}
}

func countIssuer(e *env, issuer managedcert.Issuer) int {
	n := 0
	for _, i := range e.issuer.issuers {
		if i == issuer {
			n++
		}
	}
	return n
}

// Once the zone presents its own certificate, Cloudflare stops presenting
// the shared one there, so the zone's routes that checked for the shared one
// move with it, each keeping its TLS versions. A route in another zone is
// not touched.
func TestTheZonesRoutesMoveToItsOwnCertificate(t *testing.T) {
	e := newEnv(t, true)
	withZonePull(e)
	shared := publishOption(true, pullShared)
	if err := e.opts.save(shared); err != nil {
		t.Fatal(err)
	}
	old := &gateonv1.Route{Name: "old", Rule: "Host(`old.example.com`)", Tls: &gateonv1.RouteTLSConfig{OptionId: shared.GetId()}}
	elsewhere := &gateonv1.Route{Name: "elsewhere", Rule: "Host(`app.example.org`)", Tls: &gateonv1.RouteTLSConfig{OptionId: shared.GetId()}}
	_ = e.routes.save(old)
	_ = e.routes.save(elsewhere)
	p := mustPlan(t, e, appRequest())
	if !strings.Contains(steps(p.GetSteps()), "route:update") {
		t.Fatalf("plan %s", steps(p.GetSteps()))
	}
	if res := publishApp(t, e, appRequest()); !res.GetOk() {
		t.Fatal(res.GetError())
	}
	moved, _ := e.routes.get(old.GetId())
	zone12 := optionNamed(e, "publish-tls12-cloudflare-zone")
	if zone12 == nil || moved.GetTls().GetOptionId() != zone12.GetId() || zone12.GetMinTlsVersion() != "TLS1.2" {
		t.Fatalf("moved route option %q, zone TLS 1.2 option %+v", moved.GetTls().GetOptionId(), zone12)
	}
	if got, _ := e.routes.get(elsewhere.GetId()); got.GetTls().GetOptionId() != shared.GetId() {
		t.Fatal("a route in another zone was moved")
	}
}

// A publish that fails after the upload takes the zone's certificate back,
// at Cloudflare and here, and puts the moved routes back.
func TestAFailedPublishTakesTheZonesCertificateBack(t *testing.T) {
	e := newEnv(t, true)
	withZonePull(e)
	shared := publishOption(false, pullShared)
	_ = e.opts.save(shared)
	old := &gateonv1.Route{Name: "old", Rule: "Host(`old.example.com`)", Tls: &gateonv1.RouteTLSConfig{OptionId: shared.GetId()}}
	_ = e.routes.save(old)
	e.zone.failDNS = true
	p := mustPlan(t, e, appRequest())
	res, err := e.svc.Apply(context.Background(), appRequest(), p.GetPlanHash())
	if err != nil || res.GetOk() || !res.GetRolledBack() {
		t.Fatalf("Apply = %+v, %v", res, err)
	}
	if _, err := e.certs.Get(context.Background(), zoneCertPrefix+"z1"); !errors.Is(err, managedcert.ErrNotFound) {
		t.Fatalf("the zone's certificate was kept: %v", err)
	}
	if !slices.ContainsFunc(e.issuer.revoked, func(id string) bool { return strings.HasPrefix(id, "aop-") }) {
		t.Fatalf("the upload was not removed: revoked %v", e.issuer.revoked)
	}
	if got, _ := e.routes.get(old.GetId()); got.GetTls().GetOptionId() != shared.GetId() {
		t.Fatal("the moved route was not put back")
	}
	if authority(e, zoneAuthorityID) != nil {
		t.Fatal("the authority was kept")
	}
}

// Without an encryption key the gateway cannot keep its own CA, so the
// route checks for Cloudflare's shared certificate, as before, and the plan
// says why.
func TestWithoutAKeyTheRouteChecksForTheSharedCertificate(t *testing.T) {
	e := newEnv(t, true)
	pull := withZonePull(e)
	pull.err = errors.New("needs GATEON_ENCRYPTION_KEY")
	p := mustPlan(t, e, appRequest())
	if !slices.ContainsFunc(p.GetWarnings(), func(w string) bool { return strings.Contains(w, "GATEON_ENCRYPTION_KEY") }) {
		t.Fatalf("warnings %v", p.GetWarnings())
	}
	if res := publishApp(t, e, appRequest()); !res.GetOk() {
		t.Fatal(res.GetError())
	}
	if optionNamed(e, "publish-tls13-cloudflare-only") == nil || authority(e, originPullAuthorityID) == nil {
		t.Fatal("the shared check was not set up")
	}
	if countIssuer(e, managedcert.IssuerGateonOriginPull) != 0 {
		t.Fatal("a zone certificate was uploaded")
	}
}
