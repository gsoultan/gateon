// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"errors"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/router"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// OriginPullCA is the gateway's own origin-pull CA (ADR 0115, phase 3).
// With it, a route that accepts only Cloudflare checks for a certificate
// this gateway uploaded to the zone, rather than the one Cloudflare shares
// between all its customers.
type OriginPullCA interface {
	// Available is nil when the CA can be used, and otherwise why not: it
	// needs GATEON_ENCRYPTION_KEY, so its key is never stored in the clear.
	Available(ctx context.Context) error
	// Install creates the CA if there is none, writes its certificate where
	// the client authority reads it, and returns that path.
	Install(ctx context.Context) (string, error)
}

// zoneAuthorityID is the client authority that verifies the zone's own
// origin-pull certificate. The shared one, originPullAuthorityID, stays for
// the routes of zones that do not have their own.
const zoneAuthorityID = "publish-gateon-origin-pull"

// zoneCertPrefix starts a zone's origin-pull certificate's id, which is
// fixed so a zone has exactly one.
const zoneCertPrefix = "origin-pull-"

// actionUpdate is a step that changes an object that exists.
const actionUpdate = "update"

// move is a route that checked for Cloudflare's shared certificate and now
// checks for the zone's own, keeping its TLS versions.
type move struct {
	route *gateonv1.Route
	tls12 bool
}

// zonePullReady reports whether the zone's own origin-pull certificate can
// be used for p, and warns why not when it cannot.
func (s *Service) zonePullReady(ctx context.Context, p *plan) bool {
	if s.d.OriginPull == nil || !p.canAct() || s.certs() == nil {
		return false
	}
	if err := s.d.OriginPull.Available(ctx); err != nil {
		p.warn("The route checks for Cloudflare's shared origin-pull certificate, which every Cloudflare customer's "+
			"zone presents: %v.", err)
		return false
	}
	return true
}

// planZonePull plans the zone's own origin-pull certificate: the authority
// that trusts the gateway's origin-pull CA, the certificate uploaded to the
// zone, and moving the zone's routes that checked for the shared one.
func (s *Service) planZonePull(ctx context.Context, p *plan) {
	z := p.out.GetZone()
	has := slices.ContainsFunc(s.d.Globals.Get(ctx).GetTls().GetClientAuthorities(),
		func(a *gateonv1.ClientAuthority) bool { return a.GetId() == zoneAuthorityID })
	p.authority = !has
	p.step(kindAuthority, actionOf(has), "Cloudflare origin pull (this gateway's zones)",
		"Verifies the certificate Gateon uploads to each zone, signed by its own origin-pull CA.")
	_, err := s.certs().Get(ctx, zoneCertPrefix+z.GetZoneId())
	p.zoneCert = errors.Is(err, managedcert.ErrNotFound)
	p.step(kindCertificate, actionOf(!p.zoneCert), "Origin-pull certificate for "+z.GetZoneName(),
		"Uploaded to Cloudflare, which presents it instead of its shared certificate to every origin of "+
			z.GetZoneName()+"; renewed 30 days before it expires.")
	p.migrate = s.sharedPullRoutes(ctx, z.GetZoneName())
	for _, m := range p.migrate {
		p.step(kindRoute, actionUpdate, m.route.GetName(), "Checks for the zone's own origin-pull certificate, "+
			"which Cloudflare presents instead of the shared one from now on.")
	}
	if p.zoneCert {
		s.warnSharedChecks(ctx, p)
	}
}

// sharedPullRoutes are the routes in zone whose TLS option is one of
// publishing's that checks for Cloudflare's shared certificate. Once the
// zone has its own, Cloudflare stops presenting the shared one there, so
// they move with it.
func (s *Service) sharedPullRoutes(ctx context.Context, zone string) []move {
	shared := map[string]bool{} // option id -> TLS 1.2 allowed
	for _, tls12 := range []bool{false, true} {
		name := publishOption(tls12, pullShared).GetName()
		found, _ := s.d.TLSOptions.ListPaginated(ctx, 0, 0, name)
		for _, o := range found {
			if o.GetName() == name {
				shared[o.GetId()] = tls12
			}
		}
	}
	if len(shared) == 0 {
		return nil
	}
	all, _ := s.d.Routes.ListPaginated(ctx, 0, maxRoutesScanned, "", nil)
	var out []move
	for _, rt := range all {
		host := router.HostFromRule(rt.GetRule())
		tls12, ok := shared[rt.GetTls().GetOptionId()]
		if ok && (host == zone || strings.HasSuffix(host, "."+zone)) {
			out = append(out, move{route: rt, tls12: tls12})
		}
	}
	return out
}

// warnSharedChecks names the client authorities, other than publishing's,
// that trust Cloudflare's shared certificate: a route made by hand that uses
// one stops accepting Cloudflare for hosts in this zone.
func (s *Service) warnSharedChecks(ctx context.Context, p *plan) {
	for _, a := range s.d.Globals.Get(ctx).GetTls().GetClientAuthorities() {
		if a.GetCaFile() == originPullCA && a.GetId() != originPullAuthorityID {
			p.warn("Client authority %q trusts Cloudflare's shared origin-pull certificate. Cloudflare presents "+
				"%s's own certificate from now on, so a route in that zone that uses it will refuse Cloudflare.",
				a.GetName(), p.out.GetZone().GetZoneName())
		}
	}
}

// applyZonePull issues and uploads the zone's certificate, then moves the
// zone's routes to the option that checks for it. The certificate comes
// first: until Cloudflare presents it, the routes still need the shared one.
func (s *Service) applyZonePull(ctx context.Context, r *run) error {
	if !r.p.s.zonePull {
		return nil
	}
	if r.p.zoneCert {
		if err := s.installZoneCert(ctx, r); err != nil {
			return err
		}
	}
	for _, m := range r.p.migrate {
		if err := s.moveRoute(ctx, r, m); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) installZoneCert(ctx context.Context, r *run) error {
	store := s.certs()
	if store == nil {
		return errNoStore
	}
	z := r.p.out.GetZone()
	issued, err := s.d.Issuer.Issue(ctx, managedcert.Certificate{ID: zoneCertPrefix + z.GetZoneId(),
		Hosts: []string{z.GetZoneName()}, Issuer: managedcert.IssuerGateonOriginPull, ZoneID: z.GetZoneId()})
	if err != nil {
		return stepError("uploading the zone's origin-pull certificate", err)
	}
	revoke := func(ctx context.Context) error { return s.d.Issuer.Revoke(ctx, issued) }
	stored, err := store.AddOnce(ctx, issued)
	if err != nil || stored.ProviderCertID != issued.ProviderCertID {
		// Another replica uploaded the zone's certificate at the same time;
		// keep its, take ours back.
		_ = revoke(ctx)
		return stepError("storing the zone's origin-pull certificate", err)
	}
	r.done(kindCertificate, "Origin-pull certificate for "+z.GetZoneName(), stored.ID, func(ctx context.Context) error {
		return errorsJoin(store.Delete(ctx, stored.ID), revoke(ctx))
	})
	return nil
}

func (s *Service) moveRoute(ctx context.Context, r *run, m move) error {
	optID, err := s.ensureOption(ctx, r, publishOption(m.tls12, pullZone))
	if err != nil {
		return err
	}
	rt := m.route
	moved := proto.Clone(rt).(*gateonv1.Route)
	moved.Tls.OptionId = optID
	if err := s.d.Routes.SaveRoute(ctx, moved); err != nil {
		return stepError("moving route "+rt.GetName()+" to the zone's origin-pull certificate", err)
	}
	r.done(kindRoute, rt.GetName(), rt.GetId(), func(ctx context.Context) error {
		return s.d.Routes.SaveRoute(ctx, proto.Clone(rt).(*gateonv1.Route))
	})
	return nil
}

// ensureOption returns the id of the option named like want, creating it
// when there is none, as planTLSOption does for the route being published.
func (s *Service) ensureOption(ctx context.Context, r *run, want *gateonv1.TLSOption) (string, error) {
	found, _ := s.d.TLSOptions.ListPaginated(ctx, 0, 0, want.GetName())
	for _, o := range found {
		if o.GetName() == want.GetName() {
			return o.GetId(), nil
		}
	}
	if err := s.d.TLSOptions.SaveTLSOption(ctx, want); err != nil {
		return "", stepError("creating TLS option "+want.GetName(), err)
	}
	r.done(kindTLSOption, want.GetName(), want.GetId(), func(ctx context.Context) error {
		return s.d.TLSOptions.DeleteTLSOption(ctx, want.GetId())
	})
	return want.GetId(), nil
}
