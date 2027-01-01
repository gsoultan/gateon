// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/gsoultan/gateon/internal/managedcert"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

func appRequest() *gateonv1.PublishRequest {
	return &gateonv1.PublishRequest{Host: "app.example.com", UpstreamUrl: "10.0.0.12:8080"}
}

func steps(p []*gateonv1.PublishStep) string {
	var b []string
	for _, s := range p {
		b = append(b, s.GetKind()+":"+s.GetAction())
	}
	return strings.Join(b, " ")
}

func mustPlan(t *testing.T, e *env, req *gateonv1.PublishRequest) *gateonv1.PublishPlan {
	t.Helper()
	p, err := e.svc.Plan(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestPlanOnCloudflareChoosesOriginCA: a proxied host in a zone the token
// sees gets an Origin CA certificate, the WEB_APP policies, the
// Cloudflare-only TLS option and a new proxied record.
func TestPlanOnCloudflareChoosesOriginCA(t *testing.T) {
	e := newEnv(t, true)
	p := mustPlan(t, e, appRequest())
	if p.GetCertificateSource() != gateonv1.CertificateSource_CERTIFICATE_SOURCE_CLOUDFLARE_ORIGIN_CA {
		t.Fatalf("source = %v", p.GetCertificateSource())
	}
	want := "certificate:create service:create middleware:create middleware:create middleware:create " +
		"middleware:create tls_option:create client_authority:create zone_setting:create route:create dns_record:create"
	if got := steps(p.GetSteps()); got != want {
		t.Fatalf("steps\n got %s\nwant %s", got, want)
	}
	if len(p.GetBlockers()) != 0 || p.GetPlanHash() == "" {
		t.Fatalf("blockers %v, hash %q", p.GetBlockers(), p.GetPlanHash())
	}
}

func TestPlanChangesNothing(t *testing.T) {
	e := newEnv(t, true)
	mustPlan(t, e, appRequest())
	if e.routes.len()+e.services.len()+e.mws.len()+e.opts.len() != 0 || e.issuer.issued != 0 || len(e.zone.records) != 0 {
		t.Fatal("planning created something")
	}
}

func TestPlanWithoutCloudflareUsesLetsEncrypt(t *testing.T) {
	e := newEnv(t, false)
	p := mustPlan(t, e, appRequest())
	if p.GetCertificateSource() != gateonv1.CertificateSource_CERTIFICATE_SOURCE_ACME_HTTP01 {
		t.Fatalf("source = %v", p.GetCertificateSource())
	}
	if got := steps(p.GetSteps()); !strings.Contains(got, "dns_record:skip") || strings.Contains(got, "zone_setting") {
		t.Fatalf("steps %s", got)
	}
	// A zone Cloudflare does not serve has no Cloudflare to accept only:
	// the default publishes, with no origin-pull step and no client
	// certificate demanded of visitors.
	if len(p.GetBlockers()) != 0 || strings.Contains(steps(p.GetSteps()), "client_authority") {
		t.Fatalf("blockers %v, steps %s", p.GetBlockers(), steps(p.GetSteps()))
	}
}

// TestPlanOnCloudflareWithoutATokenBlocksAcceptingOnlyCloudflare: the zone
// is on Cloudflare but cannot be acted on, so "only Cloudflare" would be a
// promise the gateway cannot keep.
func TestPlanOnCloudflareWithoutATokenBlocksAcceptingOnlyCloudflare(t *testing.T) {
	e := newEnv(t, false)
	onCloudflareNameservers(e)
	if p := mustPlan(t, e, appRequest()); len(p.GetBlockers()) == 0 {
		t.Fatal("restricting to Cloudflare without a token was not blocked")
	}
	req := appRequest()
	req.AllowAnySource = true
	if p := mustPlan(t, e, req); len(p.GetBlockers()) != 0 {
		t.Fatalf("blockers %v", p.GetBlockers())
	}
}

func TestPlanRefusesARecordPointingElsewhere(t *testing.T) {
	e := newEnv(t, true)
	e.zone.records["r1"] = cfRecord("app.example.com", "198.51.100.7", true)
	p := mustPlan(t, e, appRequest())
	if len(p.GetBlockers()) != 1 || !strings.Contains(p.GetBlockers()[0], "198.51.100.7") {
		t.Fatalf("blockers %v", p.GetBlockers())
	}
	e.zone.records["r1"] = cfRecord("app.example.com", "203.0.113.4", true)
	if p := mustPlan(t, e, appRequest()); !strings.Contains(steps(p.GetSteps()), "dns_record:reuse") || len(p.GetBlockers()) != 0 {
		t.Fatalf("matching record: %s, %v", steps(p.GetSteps()), p.GetBlockers())
	}
}

func TestPlanOriginCAWithDNSOnlyIsBlocked(t *testing.T) {
	e := newEnv(t, true)
	req := appRequest()
	req.DnsOnly = true
	req.CertificateSource = gateonv1.CertificateSource_CERTIFICATE_SOURCE_CLOUDFLARE_ORIGIN_CA
	if p := mustPlan(t, e, req); len(p.GetBlockers()) == 0 {
		t.Fatal("an Origin CA certificate on a DNS-only record was not blocked")
	}
	req.CertificateSource = gateonv1.CertificateSource_CERTIFICATE_SOURCE_AUTO
	if p := mustPlan(t, e, req); p.GetCertificateSource() != gateonv1.CertificateSource_CERTIFICATE_SOURCE_ACME_DNS01_CLOUDFLARE {
		t.Fatalf("AUTO with DNS-only chose %v", p.GetCertificateSource())
	}
}

// A DNS-only host on a zone the token can act on gets Let's Encrypt over
// DNS-01: no inbound port, and a certificate browsers trust. It used to get
// HTTP-01, which fails on a gateway that port 80 does not reach.
func TestPublishingADNSOnlyHostObtainsLetsEncryptOverDNS01(t *testing.T) {
	e := newEnv(t, true)
	req := appRequest()
	req.DnsOnly = true
	p := mustPlan(t, e, req)
	if len(p.GetBlockers()) != 0 || !strings.Contains(steps(p.GetSteps()), "certificate:create") {
		t.Fatalf("plan %s, blockers %v", steps(p.GetSteps()), p.GetBlockers())
	}
	res, err := e.svc.Apply(context.Background(), req, p.GetPlanHash())
	if err != nil || !res.GetOk() {
		t.Fatalf("Apply = %+v, %v", res, err)
	}
	if len(e.issuer.issuers) != 1 || e.issuer.issuers[0] != managedcert.IssuerACMEDNS01 {
		t.Fatalf("issued by %v, want one Let's Encrypt DNS-01 certificate", e.issuer.issuers)
	}
	rt, _ := e.routes.get(res.GetRouteId())
	if rt.GetTls().GetAcmeEnabled() || len(rt.GetTls().GetCertificateIds()) != 1 {
		t.Fatalf("route tls %+v: the DNS-01 certificate is attached, autocert is not used", rt.GetTls())
	}
}

// Without a token that can act on the zone, DNS-01 is refused at planning
// rather than failing half way through a publish.
func TestPublishingOverDNS01WithoutATokenIsBlocked(t *testing.T) {
	e := newEnv(t, false)
	req := appRequest()
	req.DnsOnly, req.SkipDnsRecord = true, true
	req.CertificateSource = gateonv1.CertificateSource_CERTIFICATE_SOURCE_ACME_DNS01_CLOUDFLARE
	p := mustPlan(t, e, req)
	if !slices.ContainsFunc(p.GetBlockers(), func(b string) bool { return strings.Contains(b, "Zone · DNS · Edit") }) {
		t.Fatalf("blockers %v", p.GetBlockers())
	}
}

func TestApplyCreatesEverythingInOrder(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	p := mustPlan(t, e, appRequest())
	res, err := e.svc.Apply(ctx, appRequest(), p.GetPlanHash())
	if err != nil || !res.GetOk() {
		t.Fatalf("Apply = %+v, %v", res, err)
	}
	rt, ok := e.routes.get(res.GetRouteId())
	if !ok || rt.GetRule() != "Host(`app.example.com`)" || rt.GetServiceId() != res.GetServiceId() ||
		len(rt.GetMiddlewares()) != 4 || len(rt.GetTls().GetCertificateIds()) != 1 || rt.GetEntrypoints()[0] != "https" {
		t.Fatalf("route %+v", rt)
	}
	opt, _ := e.opts.get(rt.GetTls().GetOptionId())
	if opt.GetMinTlsVersion() != "TLS1.3" || opt.GetClientAuthType() != "RequireAndVerifyClientCert" {
		t.Fatalf("tls option %+v", opt)
	}
	if !e.zone.originPulls || len(e.zone.records) != 1 || e.issuer.issued != 1 || e.reloads == 0 {
		t.Fatalf("origin pulls %t, records %d, issued %d, reloads %d", e.zone.originPulls, len(e.zone.records), e.issuer.issued, e.reloads)
	}
	if _, ok := e.globals.GetCertificate(rt.GetTls().GetCertificateIds()[0]); !ok {
		t.Fatal("the route names a certificate the settings do not hold")
	}
	svc, _ := e.services.get(res.GetServiceId())
	if svc.GetWeightedTargets()[0].GetUrl() != "http://10.0.0.12:8080" || svc.GetHealthCheckType() != gateonv1.HealthCheckType_HEALTH_CHECK_TYPE_UNSPECIFIED {
		t.Fatalf("service %+v", svc)
	}
}

// TestApplyRollsBackWhenALateStepFails: the DNS record is the last step; when
// it fails, everything created before it is removed and the certificate
// revoked.
func TestApplyRollsBackWhenALateStepFails(t *testing.T) {
	e := newEnv(t, true)
	e.zone.failDNS = true
	ctx := context.Background()
	p := mustPlan(t, e, appRequest())
	res, err := e.svc.Apply(ctx, appRequest(), p.GetPlanHash())
	if err != nil {
		t.Fatal(err)
	}
	if res.GetOk() || !res.GetRolledBack() || !strings.Contains(res.GetError(), "DNS record") {
		t.Fatalf("result %+v", res)
	}
	if n := e.routes.len() + e.services.len() + e.mws.len() + e.opts.len(); n != 0 {
		t.Fatalf("%d objects left behind", n)
	}
	if len(e.issuer.revoked) != 1 || e.zone.originPulls {
		t.Fatalf("revoked %v, origin pulls %t", e.issuer.revoked, e.zone.originPulls)
	}
	if list, _, _ := e.certs.List(ctx, 0, 10); len(list) != 0 {
		t.Fatalf("%d managed certificates left", len(list))
	}
	if len(e.globals.Get(ctx).GetTls().GetCertificates()) != 0 || len(e.globals.Get(ctx).GetTls().GetClientAuthorities()) != 0 {
		t.Fatal("global settings keep what the publish added")
	}
	for _, st := range res.GetSteps() {
		if st.GetOutcome() == "done" || st.GetOutcome() == "rollback_failed" {
			t.Fatalf("step %v not undone", st)
		}
	}
}

func TestApplyRefusesAChangedPlan(t *testing.T) {
	e := newEnv(t, true)
	p := mustPlan(t, e, appRequest())
	e.zone.records["r1"] = cfRecord("app.example.com", "203.0.113.4", true) // the world changed
	if _, err := e.svc.Apply(context.Background(), appRequest(), p.GetPlanHash()); !errors.Is(err, ErrPlanChanged) {
		t.Fatalf("err = %v", err)
	}
	if e.issuer.issued != 0 {
		t.Fatal("a changed plan issued a certificate")
	}
}

func TestApplyRefusesABlockedPlan(t *testing.T) {
	e := newEnv(t, false)
	onCloudflareNameservers(e)
	p := mustPlan(t, e, appRequest())
	if _, err := e.svc.Apply(context.Background(), appRequest(), p.GetPlanHash()); !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v", err)
	}
}

func TestApplyReusesSharedPolicies(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	p := mustPlan(t, e, appRequest())
	if _, err := e.svc.Apply(ctx, appRequest(), p.GetPlanHash()); err != nil {
		t.Fatal(err)
	}
	second := &gateonv1.PublishRequest{Host: "api.example.com", UpstreamUrl: "10.0.0.13:8080"}
	p2 := mustPlan(t, e, second)
	if got := steps(p2.GetSteps()); strings.Contains(got, "middleware:create") || !strings.Contains(got, "tls_option:reuse") ||
		!strings.Contains(got, "zone_setting:reuse") || !strings.Contains(got, "client_authority:reuse") {
		t.Fatalf("second publish steps %s", got)
	}
	if _, err := e.svc.Apply(ctx, second, p2.GetPlanHash()); err != nil {
		t.Fatal(err)
	}
	if e.mws.len() != 4 {
		t.Fatalf("%d middlewares after two publishes, want 4", e.mws.len())
	}
}

func TestPlanBlocksAHostAlreadyServed(t *testing.T) {
	e := newEnv(t, true)
	_ = e.routes.save(&gateonv1.Route{Name: "existing", Rule: "Host(`app.example.com`)"})
	if p := mustPlan(t, e, appRequest()); len(p.GetBlockers()) == 0 {
		t.Fatal("a second route for the same host was not blocked")
	}
}

func TestApplyIsBounded(t *testing.T) {
	e := newEnv(t, true)
	var releases []func()
	for i := range maxConcurrent {
		r, err := e.svc.acquire(string(rune('a' + i)))
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, r)
	}
	if _, err := e.svc.acquire("z"); !errors.Is(err, ErrBusy) {
		t.Fatalf("a fifth publish: %v", err)
	}
	releases[0]()
	if _, err := e.svc.acquire("b"); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second publish of one host: %v", err)
	}
}

func TestGRPCGetsGRPCWebForItsOwnOriginOnly(t *testing.T) {
	e := newEnv(t, true)
	req := &gateonv1.PublishRequest{Host: "rpc.example.com", UpstreamUrl: "10.0.0.30:9090", UpstreamProtocol: "h2c",
		GrpcWebOrigins: []string{"https://www.example.com"}}
	p := mustPlan(t, e, req)
	res, err := e.svc.Apply(context.Background(), req, p.GetPlanHash())
	if err != nil || !res.GetOk() {
		t.Fatalf("%+v %v", res, err)
	}
	rt, _ := e.routes.get(res.GetRouteId())
	svc, _ := e.services.get(res.GetServiceId())
	if rt.GetType() != "grpc" || svc.GetBackendType() != "grpc" || svc.GetWeightedTargets()[0].GetUrl() != "h2c://10.0.0.30:9090" {
		t.Fatalf("route %v service %v", rt, svc)
	}
	mws := e.mws.list("grpcweb")
	if len(mws) == 0 {
		t.Fatal("no gRPC-Web policy")
	}
	if got := mws[0].GetConfig()["allowed_origins"]; got != "https://rpc.example.com,https://www.example.com" {
		t.Fatalf("allowed origins %q", got)
	}
}

// onCloudflareNameservers makes the zone look like Cloudflare's to a gateway
// with no token: it can see the zone is there, and cannot act on it.
func onCloudflareNameservers(e *env) {
	e.svc.d.Zones.LookupNS = func(context.Context, string) ([]*net.NS, error) {
		return []*net.NS{{Host: "ada.ns.cloudflare.com."}, {Host: "bob.ns.cloudflare.com."}}, nil
	}
}

// TestPublishCanTurnOnMutualTLSForTheNewService: the plan says so, and the
// apply turns it on for the service it just created, before anything can
// route to it; a failure undoes the publish.
func TestPublishCanTurnOnMutualTLSForTheNewService(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	var turnedOn []string
	fail := false
	e.svc.d.MutualTLS = func(_ context.Context, id string) error {
		if fail {
			return errors.New("mutual TLS to services needs GATEON_ENCRYPTION_KEY")
		}
		turnedOn = append(turnedOn, id)
		return nil
	}
	req := appRequest()
	req.MutualTls = true
	p := mustPlan(t, e, req)
	if !strings.Contains(steps(p.GetSteps()), "service:create mutual_tls:create middleware") {
		t.Fatalf("steps %s", steps(p.GetSteps()))
	}
	res, err := e.svc.Apply(ctx, req, p.GetPlanHash())
	if err != nil || !res.GetOk() || len(turnedOn) != 1 || turnedOn[0] != res.GetServiceId() {
		t.Fatalf("Apply = %+v, %v, turned on %v", res, err, turnedOn)
	}

	again := appRequest()
	again.Host, again.ServiceName, again.MutualTls = "other.example.com", "other", true
	p = mustPlan(t, e, again)
	fail = true
	res, err = e.svc.Apply(ctx, again, p.GetPlanHash())
	if err != nil || res.GetOk() || !res.GetRolledBack() || !strings.Contains(res.GetError(), "mutual TLS") {
		t.Fatalf("a failed mutual TLS was not undone: %+v %v", res, err)
	}
	if e.services.len() != 1 {
		t.Fatalf("%d services left", e.services.len())
	}
}

// TestMutualTLSInAPublishIsOnlyForANewListOfInstances.
func TestMutualTLSInAPublishIsOnlyForANewListOfInstances(t *testing.T) {
	e := newEnv(t, true)
	req := appRequest()
	req.MutualTls = true
	if p := mustPlan(t, e, req); len(p.GetBlockers()) == 0 {
		t.Fatal("mutual TLS planned on a gateway without it")
	}
	e.svc.d.MutualTLS = func(context.Context, string) error { return nil }
	reg := appRequest()
	reg.MutualTls, reg.DiscoveryUrl = true, "dns:app.internal"
	if p := mustPlan(t, e, reg); len(p.GetBlockers()) == 0 {
		t.Fatal("mutual TLS planned for instances found through a registry")
	}
	_ = e.services.save(&gateonv1.Service{Name: "existing"})
	existing := appRequest()
	existing.MutualTls, existing.ExistingServiceId = true, "1"
	ids := e.services.list("")
	existing.ExistingServiceId = ids[0].GetId()
	if p := mustPlan(t, e, existing); len(p.GetBlockers()) == 0 {
		t.Fatal("mutual TLS planned for a service that is reused unchanged")
	}
}

// TestALaterFailureMarksMutualTLSRolledBack, not done, since its service is
// gone.
func TestALaterFailureMarksMutualTLSRolledBack(t *testing.T) {
	e := newEnv(t, true)
	e.zone.failDNS = true
	e.svc.d.MutualTLS = func(context.Context, string) error { return nil }
	req := appRequest()
	req.MutualTls = true
	p := mustPlan(t, e, req)
	res, err := e.svc.Apply(context.Background(), req, p.GetPlanHash())
	if err != nil || !res.GetRolledBack() {
		t.Fatalf("%+v %v", res, err)
	}
	for _, st := range res.GetSteps() {
		if st.GetKind() == kindMutualTLS && st.GetOutcome() != "rolled_back" {
			t.Fatalf("mutual TLS step %v", st)
		}
	}
}
