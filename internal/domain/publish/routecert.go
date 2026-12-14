// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"slices"
	"strings"

	"github.com/gsoultan/gateon/internal/cloudflare"
	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/router"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// RouteCertificates obtains the certificate of a route whose certificate
// source is automatic, on the route save every transport and config import
// go through (ADR 0115, section 2a). Publisher is called when a route is
// saved, not when this is built, because publishing saves routes itself and
// the two are built from each other.
type RouteCertificates struct {
	Publisher func() *Service
	// Authorize refuses a caller who may save the route but not add the
	// certificate it would get. It runs only when a certificate is to be
	// obtained, so saving a route that has one already needs no more.
	Authorize func(ctx context.Context) error
}

// AuthorizeRouteSave allows every save; refusing is the guards' job, and
// this runs after them.
func (RouteCertificates) AuthorizeRouteSave(context.Context, *gateonv1.Route) error { return nil }

// PrepareRouteCertificate implements route.CertificatePreparer.
func (r RouteCertificates) PrepareRouteCertificate(ctx context.Context, rt *gateonv1.Route) (func(context.Context, bool), error) {
	return r.Publisher().prepareRouteCertificate(ctx, rt, r.Authorize)
}

// PrepareRouteCertificate gives rt the certificate its source asks for, if
// it does not have one for its host already. AUTO is decided by the host's
// zone: a Cloudflare Origin CA certificate when the zone is on Cloudflare,
// the token can act on it and the record is proxied; Let's Encrypt over
// DNS-01 through Cloudflare when the token can act on the zone but the
// record is not proxied, and over HTTP-01 when the zone is not on Cloudflare. The returned function undoes the work when the save
// does not happen, and releases the route's previous managed certificate,
// if no other route uses it, when it does.
func (s *Service) PrepareRouteCertificate(ctx context.Context, rt *gateonv1.Route) (func(context.Context, bool), error) {
	return s.prepareRouteCertificate(ctx, rt, nil)
}

func (s *Service) prepareRouteCertificate(ctx context.Context, rt *gateonv1.Route,
	authorize func(context.Context) error) (func(context.Context, bool), error) {
	src := rt.GetTls().GetCertificateSource()
	if src == gateonv1.CertificateSource_CERTIFICATE_SOURCE_UNSPECIFIED {
		return nil, nil
	}
	if src != srcAuto && src != srcOriginCA && src != srcDNS01 && src != srcHTTP01 {
		return nil, invalid("a route's certificate can be Automatic, Cloudflare Origin CA or Let's Encrypt (DNS-01 or HTTP-01)")
	}
	host := cloudflare.NormalizeHost(router.HostFromRule(rt.GetRule()))
	if host == "" || strings.ContainsAny(host, "*{}") {
		return nil, invalid("an automatic certificate needs a rule that names one host, such as Host(`app.example.com`)")
	}
	if s.covered(ctx, rt, host, src) {
		return nil, nil
	}
	if authorize != nil {
		if err := authorize(ctx); err != nil {
			return nil, err
		}
	}
	release, err := s.acquire(host)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.obtainForRoute(ctx, rt, host, src)
}

func (s *Service) obtainForRoute(ctx context.Context, rt *gateonv1.Route, host string,
	src gateonv1.CertificateSource) (func(context.Context, bool), error) {
	previous := s.storedManagedIDs(ctx, rt.GetId())
	zone := s.d.Zones.Detect(ctx, host)
	if src == srcAuto {
		src = autoRouteSource(zone)
	}
	tlsConf := rt.GetTls()
	if src == srcHTTP01 {
		tlsConf.AcmeEnabled = true
		tlsConf.CertificateIds = slices.DeleteFunc(tlsConf.CertificateIds, isManagedID)
		return s.afterRouteSave(rt, previous, nil), nil
	}
	issuer := issuerOf(src)
	if zone.GetZoneId() == "" {
		return nil, invalid("a %s needs an API token that can see its zone, with %s", certName(issuer, host), permissionFor(issuer))
	}
	id, undo, err := s.installManaged(ctx, issuer, host,
		keyTypeOf(gateonv1.CertificateKeyType_CERTIFICATE_KEY_TYPE_UNSPECIFIED), zone.GetZoneId())
	if err != nil {
		return nil, err
	}
	tlsConf.CertificateIds = []string{id}
	tlsConf.AcmeEnabled = false
	return s.afterRouteSave(rt, previous, undo), nil
}

// autoRouteSource is what Automatic means for a route on zone: Origin CA
// behind a proxied record, Let's Encrypt over DNS-01 on any other record in
// a zone the token can act on, and over HTTP-01 when it cannot.
func autoRouteSource(zone *gateonv1.ZoneDetection) gateonv1.CertificateSource {
	switch {
	case zone.GetZoneId() == "":
		return srcHTTP01
	case zone.GetRecordExists() && zone.GetRecordProxied():
		return srcOriginCA
	default:
		return srcDNS01
	}
}

// permissionFor is the token permission an issuer needs on the zone.
func permissionFor(issuer managedcert.Issuer) string {
	if issuer == managedcert.IssuerACMEDNS01 {
		return "Zone · DNS · Edit"
	}
	return "Zone · SSL and Certificates · Edit"
}

// covered reports whether rt already has what src asks for, for host. A
// route saved again unchanged therefore costs nothing, and a published route,
// which carries its certificate already, is not given a second one.
func (s *Service) covered(ctx context.Context, rt *gateonv1.Route, host string, src gateonv1.CertificateSource) bool {
	if (src == srcAuto || src == srcHTTP01) && rt.GetTls().GetAcmeEnabled() &&
		!slices.ContainsFunc(rt.GetTls().GetCertificateIds(), isManagedID) {
		return true
	}
	if src == srcHTTP01 {
		return false
	}
	store := s.certs()
	if store == nil {
		return false
	}
	for _, id := range rt.GetTls().GetCertificateIds() {
		if !isManagedID(id) {
			continue
		}
		c, err := store.Get(ctx, strings.TrimPrefix(id, managedCertPrefix))
		if err == nil && slices.Contains(c.Hosts, host) && (src == srcAuto || c.Issuer == issuerOf(src)) {
			return true
		}
	}
	return false
}

func (s *Service) afterRouteSave(rt *gateonv1.Route, previous []string, undo func(context.Context) error) func(context.Context, bool) {
	return func(ctx context.Context, saved bool) {
		if !saved {
			if undo != nil {
				_ = undo(ctx)
			}
			return
		}
		s.releaseUnused(ctx, previous, rt)
	}
}

// releaseUnused removes the managed certificates in ids that rt no longer
// carries and no other route uses: its entry (which reloads TLS), its row,
// and at Cloudflare.
func (s *Service) releaseUnused(ctx context.Context, ids []string, rt *gateonv1.Route) {
	store := s.certs()
	if store == nil || len(ids) == 0 {
		return
	}
	for _, id := range ids {
		if slices.Contains(rt.GetTls().GetCertificateIds(), id) || s.usedElsewhere(ctx, id, rt.GetId()) {
			continue
		}
		c, err := store.Get(ctx, strings.TrimPrefix(id, managedCertPrefix))
		if err != nil || c.Issuer == managedcert.IssuerGateonServiceClient {
			// The gateway's own client certificate is never a route's to
			// release: services that require mutual TLS present it.
			continue
		}
		_ = s.removeCertificateEntry(ctx, id)
		_ = store.Delete(ctx, c.ID)
		if c.Issuer == managedcert.IssuerCloudflareOriginCA {
			_ = s.d.Issuer.Revoke(ctx, c)
		}
	}
}

func (s *Service) usedElsewhere(ctx context.Context, id, routeID string) bool {
	all, _ := s.d.Routes.ListPaginated(ctx, 0, maxRoutesScanned, "", nil)
	return slices.ContainsFunc(all, func(r *gateonv1.Route) bool {
		return r.GetId() != routeID && slices.Contains(r.GetTls().GetCertificateIds(), id)
	})
}

// maxRoutesScanned bounds the scan for other users of a certificate. A
// gateway with more routes than this keeps a certificate it might have
// released, which costs a renewal, never an outage.
const maxRoutesScanned = 5000

func (s *Service) storedManagedIDs(ctx context.Context, id string) []string {
	if id == "" {
		return nil
	}
	old, ok := s.d.Routes.GetRoute(ctx, id)
	if !ok {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(old.GetTls().GetCertificateIds()), func(id string) bool { return !isManagedID(id) })
}

// ManagedCertificateID is the id of the global certificate entry that points
// at the managed certificate with this id.
func ManagedCertificateID(id string) string { return managedCertPrefix + id }

func isManagedID(id string) bool { return strings.HasPrefix(id, managedCertPrefix) }
