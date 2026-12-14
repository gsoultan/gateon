// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"net"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/gsoultan/gateon/internal/cloudflare"
	"github.com/gsoultan/gateon/internal/managedcert"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// managedCertPrefix starts the id of a Certificate entry that points at a
// managed certificate's files.
const managedCertPrefix = "managed-"

// kindGRPC is both the route type and the service backend type for gRPC.
const kindGRPC = "grpc"

func (s *Service) applyCertificate(ctx context.Context, r *run) error {
	switch r.p.out.GetCertificateSource() {
	case srcExisting:
		r.certID = r.p.certificate.GetId()
	case srcOriginCA, srcDNS01:
		return s.issueManaged(ctx, r)
	}
	return nil
}

func (s *Service) issueManaged(ctx context.Context, r *run) error {
	issuer := issuerOf(r.p.out.GetCertificateSource())
	id, undo, err := s.installManaged(ctx, issuer, r.p.s.host, r.p.s.keyType, r.p.out.GetZone().GetZoneId())
	if err != nil {
		return err
	}
	r.certID = id
	r.done(kindCertificate, certName(issuer, r.p.s.host), id, undo)
	return nil
}

// issuerOf is who signs a managed certificate from src.
func issuerOf(src gateonv1.CertificateSource) managedcert.Issuer {
	if src == srcDNS01 {
		return managedcert.IssuerACMEDNS01
	}
	return managedcert.IssuerCloudflareOriginCA
}

// certName is how a managed certificate is named in a plan and a result.
func certName(issuer managedcert.Issuer, host string) string {
	if issuer == managedcert.IssuerACMEDNS01 {
		return "Let's Encrypt certificate for " + host + " (DNS-01)"
	}
	return "Cloudflare Origin CA certificate for " + host
}

// installManaged obtains a certificate for host from issuer (Cloudflare
// Origin CA, or Let's Encrypt over DNS-01 through Cloudflare), stores it,
// writes its files and adds it to the global certificates. It returns the
// certificate entry's id and how to take all of that back.
func (s *Service) installManaged(ctx context.Context, issuer managedcert.Issuer, host, keyType, zoneID string) (string, func(context.Context) error, error) {
	store := s.certs()
	if store == nil {
		return "", nil, errNoStore
	}
	issued, err := s.d.Issuer.Issue(ctx, managedcert.Certificate{Hosts: []string{host}, Issuer: issuer, KeyType: keyType, ZoneID: zoneID})
	if err != nil {
		return "", nil, stepError("obtaining the "+certName(issuer, host), err)
	}
	revoke := func(ctx context.Context) error { return s.d.Issuer.Revoke(ctx, issued) }
	stored, err := store.Add(ctx, issued)
	if err != nil {
		_ = revoke(ctx)
		return "", nil, stepError("storing the certificate", err)
	}
	id := managedCertPrefix + stored.ID
	files, err := managedcert.WriteFiles(s.d.CertDir, stored)
	if err == nil {
		err = s.addCertificateEntry(ctx, &gateonv1.Certificate{Id: id, Name: host + entrySuffix(issuer),
			CertFile: files.CertPath, KeyFile: files.KeyPath})
	}
	if err != nil {
		_ = store.Delete(ctx, stored.ID)
		_ = revoke(ctx)
		return "", nil, stepError("installing the certificate", err)
	}
	return id, func(ctx context.Context) error {
		return errorsJoin(s.removeCertificateEntry(ctx, id), store.Delete(ctx, stored.ID), revoke(ctx))
	}, nil
}

func entrySuffix(issuer managedcert.Issuer) string {
	if issuer == managedcert.IssuerACMEDNS01 {
		return " (Let's Encrypt)"
	}
	return " (Cloudflare Origin CA)"
}

func (s *Service) addCertificateEntry(ctx context.Context, c *gateonv1.Certificate) error {
	conf := proto.Clone(s.d.Globals.Get(ctx)).(*gateonv1.GlobalConfig)
	if conf.Tls == nil {
		conf.Tls = &gateonv1.TlsConfig{}
	}
	conf.Tls.Certificates = append(conf.Tls.Certificates, c)
	return s.updateGlobals(ctx, conf)
}

func (s *Service) removeCertificateEntry(ctx context.Context, id string) error {
	conf := proto.Clone(s.d.Globals.Get(ctx)).(*gateonv1.GlobalConfig)
	conf.GetTls().Certificates = slices.DeleteFunc(conf.GetTls().GetCertificates(),
		func(c *gateonv1.Certificate) bool { return c.GetId() == id })
	return s.updateGlobals(ctx, conf)
}

func (s *Service) applyService(ctx context.Context, r *run) error {
	if r.p.service != nil {
		r.res.ServiceId = r.p.service.GetId()
		return nil
	}
	svc := &gateonv1.Service{Name: r.p.s.serviceNm, WeightedTargets: r.p.s.targets,
		LoadBalancerPolicy: r.p.s.policy, HealthCheckPath: r.p.s.req.GetHealthCheckPath(),
		DiscoveryUrl: r.p.s.req.GetDiscoveryUrl(), BackendType: "http"}
	if r.p.s.grpc {
		svc.BackendType = kindGRPC
	}
	if svc.HealthCheckPath != "" && !r.p.s.grpc {
		svc.HealthCheckType = gateonv1.HealthCheckType_HEALTH_CHECK_TYPE_HTTP
	}
	if err := s.d.Services.SaveService(ctx, svc); err != nil {
		return stepError("creating the service", err)
	}
	r.res.ServiceId = svc.GetId()
	r.done(kindService, svc.GetName(), svc.GetId(), func(ctx context.Context) error {
		return s.d.Services.DeleteService(ctx, svc.GetId())
	})
	return nil
}

// applyMutualTLS turns on mutual TLS to the service just created. Its undo
// does nothing of its own, so the step reads rolled back: a rollback
// deletes the service, and the CA and the gateway's certificate are shared
// by every service that uses them.
func (s *Service) applyMutualTLS(ctx context.Context, r *run) error {
	if !r.p.s.req.GetMutualTls() || r.p.service != nil {
		return nil
	}
	if err := s.d.MutualTLS(ctx, r.res.GetServiceId()); err != nil {
		return stepError("turning on mutual TLS", err)
	}
	r.done(kindMutualTLS, "Mutual TLS to "+r.p.s.serviceNm, r.res.GetServiceId(), func(context.Context) error { return nil })
	return nil
}

func (s *Service) applyMiddlewares(ctx context.Context, r *run) error {
	for i := range r.p.mws {
		c := &r.p.mws[i]
		if c.ok {
			continue
		}
		mw := proto.Clone(c.want).(*gateonv1.Middleware)
		if err := s.d.Middlewares.SaveMiddleware(ctx, mw); err != nil {
			return stepError("creating policy "+mw.GetName(), err)
		}
		c.have, c.ok = mw, true
		r.done(kindMiddleware, mw.GetName(), mw.GetId(), func(ctx context.Context) error {
			return s.d.Middlewares.DeleteMiddleware(ctx, mw.GetId())
		})
	}
	return nil
}

func (s *Service) applyTLSOption(ctx context.Context, r *run) error {
	if r.p.authority {
		a, err := s.authorityFor(ctx, r.p.s)
		if err != nil {
			return stepError("installing the gateway's origin-pull CA", err)
		}
		if err := s.addAuthority(ctx, a); err != nil {
			return stepError("adding the Cloudflare origin-pull authority", err)
		}
		r.done(kindAuthority, a.GetName(), a.GetId(), func(ctx context.Context) error { return s.removeAuthority(ctx, a.GetId()) })
	}
	if r.p.tlsOpt.ok {
		return nil
	}
	opt := proto.Clone(r.p.tlsOpt.want).(*gateonv1.TLSOption)
	if err := s.d.TLSOptions.SaveTLSOption(ctx, opt); err != nil {
		return stepError("creating TLS option "+opt.GetName(), err)
	}
	r.p.tlsOpt.have, r.p.tlsOpt.ok = opt, true
	r.done(kindTLSOption, opt.GetName(), opt.GetId(), func(ctx context.Context) error {
		return s.d.TLSOptions.DeleteTLSOption(ctx, opt.GetId())
	})
	return nil
}

// authorityFor is the client authority s's TLS option names: the gateway's
// origin-pull CA, installed now, or Cloudflare's shared one.
func (s *Service) authorityFor(ctx context.Context, sp *spec) (*gateonv1.ClientAuthority, error) {
	if !sp.zonePull {
		return &gateonv1.ClientAuthority{Id: originPullAuthorityID, Name: "Cloudflare origin pull", CaFile: originPullCA}, nil
	}
	path, err := s.d.OriginPull.Install(ctx)
	if err != nil {
		return nil, err
	}
	return &gateonv1.ClientAuthority{Id: zoneAuthorityID, Name: "Cloudflare origin pull (this gateway's zones)", CaFile: path}, nil
}

func (s *Service) addAuthority(ctx context.Context, a *gateonv1.ClientAuthority) error {
	conf := proto.Clone(s.d.Globals.Get(ctx)).(*gateonv1.GlobalConfig)
	if conf.Tls == nil {
		conf.Tls = &gateonv1.TlsConfig{}
	}
	conf.Tls.ClientAuthorities = append(conf.Tls.ClientAuthorities, a)
	return s.updateGlobals(ctx, conf)
}

func (s *Service) removeAuthority(ctx context.Context, id string) error {
	conf := proto.Clone(s.d.Globals.Get(ctx)).(*gateonv1.GlobalConfig)
	conf.GetTls().ClientAuthorities = slices.DeleteFunc(conf.GetTls().GetClientAuthorities(),
		func(a *gateonv1.ClientAuthority) bool { return a.GetId() == id })
	return s.updateGlobals(ctx, conf)
}

func (s *Service) applyZoneSetting(ctx context.Context, r *run) error {
	if !r.p.originPulls {
		return nil
	}
	cf := s.cloudflare()
	if cf == nil {
		return cloudflare.ErrNoToken
	}
	zone := r.p.out.GetZone().GetZoneId()
	if err := cf.SetOriginPulls(ctx, zone, true); err != nil {
		return stepError("turning on Authenticated Origin Pulls", err)
	}
	r.done(kindZoneSetting, "Authenticated Origin Pulls on "+r.p.out.GetZone().GetZoneName(), zone,
		func(ctx context.Context) error { return cf.SetOriginPulls(ctx, zone, false) })
	return nil
}

func (s *Service) applyRoute(ctx context.Context, r *run) error {
	rt := &gateonv1.Route{Name: r.p.s.host, Type: "http", Entrypoints: r.p.entrypoints,
		Rule: ruleFor(r.p.s.host, r.p.s.path), ServiceId: r.res.GetServiceId(),
		Tls: &gateonv1.RouteTLSConfig{OptionId: r.p.tlsOpt.have.GetId()}}
	if r.p.s.grpc || r.p.service.GetBackendType() == kindGRPC {
		rt.Type = kindGRPC
	}
	for _, c := range r.p.mws {
		rt.Middlewares = append(rt.Middlewares, c.have.GetId())
	}
	if src := r.p.s.source; src != srcExisting {
		// Shown on the route as how its certificate is kept; the route
		// already carries it, so saving does not obtain a second one.
		rt.Tls.CertificateSource = src
	}
	if r.certID != "" {
		rt.Tls.CertificateIds = []string{r.certID}
	} else if r.p.out.GetCertificateSource() == srcHTTP01 {
		rt.Tls.AcmeEnabled = true
	}
	if err := s.d.Routes.SaveRoute(ctx, rt); err != nil {
		return stepError("creating the route", err)
	}
	r.res.RouteId = rt.GetId()
	r.done(kindRoute, rt.GetName(), rt.GetId(), func(ctx context.Context) error {
		return s.d.Routes.DeleteRoute(ctx, rt.GetId())
	})
	return nil
}

func ruleFor(host, path string) string {
	rule := "Host(`" + host + "`)"
	if path != "/" {
		rule += " && PathPrefix(`" + path + "`)"
	}
	return rule
}

func (s *Service) applyDNS(ctx context.Context, r *run) error {
	if !r.p.dnsCreate {
		return nil
	}
	cf := s.cloudflare()
	if cf == nil {
		return cloudflare.ErrNoToken
	}
	recType := "A"
	if ip := net.ParseIP(r.p.address); ip.To4() == nil {
		recType = "AAAA"
	}
	zone := r.p.out.GetZone().GetZoneId()
	rec, err := cf.CreateDNSRecord(ctx, zone, cloudflare.DNSRecord{Type: recType, Name: r.p.s.host,
		Content: r.p.address, Proxied: r.p.s.proxied, Comment: cloudflare.ManagedComment})
	if err != nil {
		return stepError("creating the DNS record", err)
	}
	r.done(kindDNSRecord, r.p.s.host, rec.ID, func(ctx context.Context) error {
		return cf.DeleteDNSRecord(ctx, zone, rec.ID)
	})
	return nil
}

// warmACME obtains the Let's Encrypt certificate now. A failure is reported
// on the step and does not undo the publish: the certificate is obtained on
// the first visit once the host reaches the gateway.
func (s *Service) warmACME(ctx context.Context, r *run) {
	if r.p.out.GetCertificateSource() != srcHTTP01 || s.d.WarmACME == nil {
		return
	}
	st := &gateonv1.PublishStep{Kind: kindCertificate, Action: actionCreate, Name: "Let's Encrypt certificate for " + r.p.s.host, Outcome: "done"}
	if err := s.d.WarmACME(ctx, r.p.s.host); err != nil {
		st.Outcome, st.Error = "pending", "Not obtained yet ("+err.Error()+"); it is requested again on the first visit."
	}
	r.res.Steps = append([]*gateonv1.PublishStep{st}, r.res.Steps...)
}
