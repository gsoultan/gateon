// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/router"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

const (
	srcAuto     = gateonv1.CertificateSource_CERTIFICATE_SOURCE_AUTO
	srcOriginCA = gateonv1.CertificateSource_CERTIFICATE_SOURCE_CLOUDFLARE_ORIGIN_CA
	srcDNS01    = gateonv1.CertificateSource_CERTIFICATE_SOURCE_ACME_DNS01_CLOUDFLARE
	srcHTTP01   = gateonv1.CertificateSource_CERTIFICATE_SOURCE_ACME_HTTP01
	srcExisting = gateonv1.CertificateSource_CERTIFICATE_SOURCE_EXISTING
)

// planCertificate resolves AUTO by the zone (ADR 0115, section 2).
func (s *Service) planCertificate(_ context.Context, p *plan) {
	src := p.s.source
	if src == srcAuto {
		src = s.autoSource(p)
	}
	p.out.CertificateSource = src
	switch src {
	case srcOriginCA:
		s.planOriginCA(p)
	case srcDNS01:
		s.planDNS01(p)
	case srcHTTP01:
		p.step(kindCertificate, actionCreate, "Let's Encrypt certificate for "+p.s.host,
			"Obtained over HTTP-01 while publishing; port 80 must reach this gateway.")
	case srcExisting:
		c, ok := s.d.Globals.GetCertificate(p.s.req.GetExistingCertificateId())
		if !ok {
			p.block("Certificate %q does not exist.", p.s.req.GetExistingCertificateId())
			return
		}
		p.certificate = c
		p.step(kindCertificate, actionReuse, c.GetName(), "The certificate you chose.")
	}
}

func (s *Service) autoSource(p *plan) gateonv1.CertificateSource {
	switch {
	case p.onCloudflare() && p.canAct() && p.s.proxied:
		return srcOriginCA
	case p.onCloudflare() && p.canAct():
		// DNS-only: browsers connect directly and need a publicly trusted
		// certificate, which DNS-01 obtains with no inbound port.
		return srcDNS01
	case p.onCloudflare():
		p.warn("%s is on Cloudflare, but the API token cannot see the zone, so Gateon cannot issue a Cloudflare "+
			"certificate or create the record. It will use Let's Encrypt; give the token Zone · Zone · Read, "+
			"Zone · DNS · Edit and Zone · SSL and Certificates · Edit on this zone to do more.", p.out.GetZone().GetZoneName())
	}
	return srcHTTP01
}

// keyLabel names a key type in a plan.
func keyLabel(keyType string) string {
	if keyType == managedcert.KeyRSA2048 {
		return "RSA 2048"
	}
	return "ECDSA P-256"
}

// planDNS01 plans a Let's Encrypt certificate obtained through a TXT record
// the token writes in the zone and removes again (ADR 0115, section 2).
func (s *Service) planDNS01(p *plan) {
	switch {
	case !p.canAct():
		p.block("Let's Encrypt over DNS-01 needs an API token that can see the zone, with Zone · DNS · Edit.")
	case s.certs() == nil:
		p.block("Gateon has no database yet; finish setup first.")
	default:
		key := keyLabel(p.s.keyType)
		p.step(kindCertificate, actionCreate, "Let's Encrypt certificate for "+p.s.host+" (DNS-01)",
			key+", obtained while publishing through a TXT record Gateon writes in "+p.out.GetZone().GetZoneName()+
				" and removes again; no inbound port is needed. Renewed when a third of its life is left.")
	}
}

func (s *Service) planOriginCA(p *plan) {
	switch {
	case !p.canAct():
		p.block("A Cloudflare Origin CA certificate needs an API token that can see the zone, with " +
			"Zone · SSL and Certificates · Edit.")
	case !p.s.proxied:
		p.block("A Cloudflare Origin CA certificate is trusted only by Cloudflare; with a DNS-only record " +
			"browsers would show a warning. Proxy the record or choose Automatic.")
	case s.certs() == nil:
		p.block("Gateon has no database yet; finish setup first.")
	default:
		key := keyLabel(p.s.keyType)
		p.step(kindCertificate, actionCreate, "Cloudflare Origin CA certificate for "+p.s.host,
			key+", valid for a year and renewed 30 days before it expires.")
	}
	z := p.out.GetZone()
	if p.s.proxied && z.GetZoneType() == "full" && depthBelowZone(p.s.host, z.GetZoneName()) > 1 {
		p.warn("Cloudflare's free edge certificate covers %s and one level below it only; %s needs Total TLS "+
			"or Advanced Certificate Manager, or visitors will see a certificate error.", z.GetZoneName(), p.s.host)
	}
}

func (s *Service) planService(ctx context.Context, p *plan) {
	if id := p.s.req.GetExistingServiceId(); id != "" {
		svc, ok := s.d.Services.GetService(ctx, id)
		if !ok {
			p.block("Service %q does not exist.", id)
			return
		}
		p.service = svc
		p.step(kindService, actionReuse, svc.GetName(), "The service you chose, unchanged.")
		if p.s.req.GetMutualTls() {
			p.block("The service you chose is reused unchanged; turn on its mutual TLS on the Services page.")
		}
		return
	}
	if found, _ := s.d.Services.ListPaginated(ctx, 0, 0, p.s.serviceNm); slices.ContainsFunc(found,
		func(v *gateonv1.Service) bool { return v.GetName() == p.s.serviceNm }) {
		p.block("A service named %q already exists; choose it as an existing service or name this one differently.", p.s.serviceNm)
		return
	}
	detail := fmt.Sprintf("%d instance(s), %s, each health-checked on its own.", len(p.s.targets), strings.ReplaceAll(p.s.policy, "_", " "))
	if p.s.req.GetDiscoveryUrl() != "" {
		detail = "Instances found through " + p.s.req.GetDiscoveryUrl() + ", re-resolved while it runs."
	}
	p.step(kindService, actionCreate, p.s.serviceNm, detail)
	s.planMutualTLS(p)
	if len(p.s.targets) > 1 {
		p.warn("Gateon has no sticky sessions: an app on several instances must keep sessions in shared storage or a cookie.")
	}
}

// planMutualTLS is mutual TLS to a new service. It needs the instances
// known now, because each is issued a certificate for its own address.
func (s *Service) planMutualTLS(p *plan) {
	if !p.s.req.GetMutualTls() {
		return
	}
	switch {
	case s.d.MutualTLS == nil:
		p.block("Mutual TLS to services is not available on this gateway.")
	case p.s.req.GetDiscoveryUrl() != "":
		p.block("Mutual TLS needs a list of instances, because each is issued a certificate for its own address; " +
			"instances found through a registry are not known in advance.")
	default:
		p.step(kindMutualTLS, actionCreate, "Mutual TLS to "+p.s.serviceNm, "The gateway presents its own certificate to each instance "+
			"and checks theirs; issue each instance its certificate on the Services page.")
	}
}

func (s *Service) planPolicies(ctx context.Context, p *plan) {
	want := profileMiddlewares(p.s.profile)
	if p.s.grpcWeb {
		want = append(want, grpcWebMiddleware(p.s))
	}
	for _, mw := range want {
		c := choice[*gateonv1.Middleware]{want: mw}
		found, _ := s.d.Middlewares.ListPaginated(ctx, 0, 0, mw.GetName())
		for _, f := range found {
			if f.GetName() != mw.GetName() {
				continue
			}
			if f.GetType() != mw.GetType() {
				p.block("A %s policy is named %q, which publishing uses for its %s policy; rename it.", f.GetType(), f.GetName(), mw.GetType())
			}
			c.have, c.ok = f, true
		}
		p.mws = append(p.mws, c)
		p.step(kindMiddleware, actionOf(c.ok), mw.GetName(), "Policy: "+mw.GetType()+".")
	}
	s.planTLSOption(ctx, p)
}

func actionOf(reuse bool) string {
	if reuse {
		return actionReuse
	}
	return actionCreate
}

func (s *Service) planTLSOption(ctx context.Context, p *plan) {
	opt := tlsOption(p.s)
	p.tlsOpt = choice[*gateonv1.TLSOption]{want: opt}
	found, _ := s.d.TLSOptions.ListPaginated(ctx, 0, 0, opt.GetName())
	for _, f := range found {
		if f.GetName() == opt.GetName() {
			p.tlsOpt.have, p.tlsOpt.ok = f, true
		}
	}
	p.step(kindTLSOption, actionOf(p.tlsOpt.ok), opt.GetName(), fmt.Sprintf("Accepts %s to %s.", opt.GetMinTlsVersion(), opt.GetMaxTlsVersion()))
	if !p.s.restrict {
		return
	}
	s.planOriginPulls(ctx, p)
}

// planOriginPulls makes the route answer only Cloudflare: its TLS option
// requires Cloudflare's origin-pull client certificate, which the zone
// presents once origin pulls are on.
func (s *Service) planOriginPulls(ctx context.Context, p *plan) {
	if p.s.zonePull {
		s.planZonePull(ctx, p)
		s.planZoneSetting(ctx, p)
		p.warn("Only connections through Cloudflare for %s are accepted: Cloudflare presents a certificate Gateon "+
			"signed and uploaded to this zone, which no other Cloudflare customer's zone can present.", p.out.GetZone().GetZoneName())
		return
	}
	has := slices.ContainsFunc(s.d.Globals.Get(ctx).GetTls().GetClientAuthorities(),
		func(a *gateonv1.ClientAuthority) bool { return a.GetId() == originPullAuthorityID })
	p.authority = !has
	p.step(kindAuthority, actionOf(has), "Cloudflare origin pull", "Verifies the client certificate Cloudflare presents.")
	if !p.canAct() {
		p.block("Accepting only Cloudflare needs an API token that can see the zone, to turn on Authenticated " +
			"Origin Pulls; or choose to accept any source.")
		return
	}
	s.planZoneSetting(ctx, p)
	p.warn("Only connections through Cloudflare are accepted. Cloudflare's shared origin-pull certificate proves " +
		"a connection came through Cloudflare, not through your account.")
}

// planZoneSetting turns zone-level Authenticated Origin Pulls on, if it is
// off: Cloudflare presents a client certificate only then.
func (s *Service) planZoneSetting(ctx context.Context, p *plan) {
	on := false
	if cf := s.cloudflare(); cf != nil {
		var err error
		if on, err = cf.OriginPulls(ctx, p.out.GetZone().GetZoneId()); err != nil {
			p.warn("Could not read whether Authenticated Origin Pulls is on (%v); publishing will turn it on.", err)
		}
	}
	p.originPulls = !on
	p.step(kindZoneSetting, actionOf(on), "Authenticated Origin Pulls on "+p.out.GetZone().GetZoneName(),
		"Cloudflare presents its client certificate to origins; origins that do not ask for one ignore it.")
}

func (s *Service) planRoute(ctx context.Context, p *plan) {
	p.entrypoints = s.chooseEntrypoints(ctx, p)
	found, _ := s.d.Routes.ListPaginated(ctx, 0, 0, p.s.host, nil)
	for _, rt := range found {
		if router.HostFromRule(rt.GetRule()) == p.s.host && routePath(rt.GetRule()) == p.s.path {
			p.block("Route %q already serves %s%s; edit it on the Routes page instead.", rt.GetName(), p.s.host, p.s.path)
		}
	}
	p.step(kindRoute, actionCreate, p.s.host, "Sends "+p.s.host+p.s.path+" to the service, after the policies.")
}

// routePath is the path prefix a rule matches, "/" when it names none.
func routePath(rule string) string {
	_, after, ok := strings.Cut(rule, "PathPrefix(`")
	if !ok {
		return "/"
	}
	path, _, _ := strings.Cut(after, "`")
	return path
}

func (s *Service) chooseEntrypoints(ctx context.Context, p *plan) []string {
	all := s.d.Entrypoints.List(ctx)
	var out []string
	for _, ep := range all {
		named := slices.Contains(p.s.req.GetEntrypointIds(), ep.GetId())
		auto := len(p.s.req.GetEntrypointIds()) == 0 && ep.GetTls().GetEnabled() && strings.HasSuffix(ep.GetAddress(), ":443")
		if named || auto {
			out = append(out, ep.GetId())
		}
	}
	switch {
	case len(p.s.req.GetEntrypointIds()) > 0 && len(out) != len(p.s.req.GetEntrypointIds()):
		p.block("A listener you chose does not exist.")
	case len(out) == 0:
		p.block("There is no HTTPS listener on port 443; add one on the Listeners page, or choose one.")
	}
	return out
}

func (s *Service) planDNS(ctx context.Context, p *plan) {
	z := p.out.GetZone()
	switch {
	case p.s.req.GetSkipDnsRecord():
		p.step(kindDNSRecord, actionSkip, p.s.host, "You chose to manage the record yourself.")
		return
	case !p.onCloudflare() || !p.canAct():
		p.step(kindDNSRecord, actionSkip, p.s.host, "Create an A record for "+p.s.host+
			" pointing to this gateway's public address at your DNS provider.")
		return
	}
	p.address = strings.TrimSpace(p.s.req.GetPublicAddress())
	if p.address == "" && s.d.PublicAddress != nil {
		p.address = s.d.PublicAddress(ctx)
	}
	if net.ParseIP(p.address) == nil {
		p.block("Gateon could not find its public address; enter the address the record should point to.")
		return
	}
	if z.GetRecordExists() {
		if z.GetRecordContent() != p.address || z.GetRecordProxied() != p.s.proxied {
			p.block("%s already has a record pointing to %s (proxied: %t); change or remove it, or manage the record yourself.",
				p.s.host, z.GetRecordContent(), z.GetRecordProxied())
			return
		}
		p.step(kindDNSRecord, actionReuse, p.s.host, "Already points to "+p.address+".")
		return
	}
	p.dnsCreate = true
	cloud := "proxied through Cloudflare"
	if !p.s.proxied {
		cloud = "DNS-only"
	}
	p.step(kindDNSRecord, actionCreate, p.s.host, "Points to "+p.address+", "+cloud+".")
}

func (s *Service) planWarnings(ctx context.Context, p *plan) {
	z := p.out.GetZone()
	if p.onCloudflare() && p.s.proxied {
		switch z.GetSslMode() {
		case "off", "flexible":
			p.warn("The zone's SSL/TLS mode is %q: Cloudflare does not check this gateway's certificate, and with "+
				"flexible it sends visitors' traffic to the gateway unencrypted. Set it to Full (strict) on Cloudflare.", z.GetSslMode())
		}
		if !config.TrustCloudflare(s.d.Globals.Get(ctx).GetWaf()) {
			p.warn("Trust Cloudflare headers is off, so every visitor will appear as a Cloudflare address in logs " +
				"and to per-client limits. Turn it on in Settings if every request reaches Gateon through Cloudflare.")
		}
	}
	if !p.s.proxied && p.s.tlsPolicy == gateonv1.TlsVersionPolicy_TLS_VERSION_POLICY_TLS13_ONLY {
		p.warn("Browsers connect directly and only TLS 1.3 is accepted; very old browsers cannot connect. Allow TLS 1.2 if you need them.")
	}
	if p.s.grpc && p.s.proxied {
		p.warn("Native gRPC clients through Cloudflare need gRPC turned on in the zone's Network settings.")
	}
	if p.s.grpcWeb {
		p.warn("Browsers can make unary and server-streaming gRPC calls only; gRPC-Web has no client or two-way streaming.")
	}
}
