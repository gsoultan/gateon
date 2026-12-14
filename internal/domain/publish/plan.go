// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// Step kinds and actions, as the plan and result name them.
const (
	kindCertificate = "certificate"
	kindService     = "service"
	kindMiddleware  = "middleware"
	kindTLSOption   = "tls_option"
	kindAuthority   = "client_authority"
	kindZoneSetting = "zone_setting"
	kindRoute       = "route"
	kindDNSRecord   = "dns_record"
	kindMutualTLS   = "mutual_tls"

	actionCreate = "create"
	actionReuse  = "reuse"
	actionSkip   = "skip"
)

// plan is a PublishPlan with what applying it needs.
type plan struct {
	s           *spec
	out         *gateonv1.PublishPlan
	service     *gateonv1.Service
	mws         []choice[*gateonv1.Middleware]
	tlsOpt      choice[*gateonv1.TLSOption]
	authority   bool // the origin-pull client authority must be created
	zoneCert    bool // the zone's own origin-pull certificate must be uploaded
	migrate     []move
	originPulls bool // zone-level origin pulls must be turned on
	entrypoints []string
	address     string
	dnsCreate   bool
	certificate *gateonv1.Certificate // an existing certificate to attach
}

// choice is an object to create (have nil) or reuse (have set).
type choice[T any] struct {
	want T
	have T
	ok   bool // have is set
}

func (p *plan) step(kind, action, name, detail string) {
	p.out.Steps = append(p.out.Steps, &gateonv1.PublishStep{Kind: kind, Action: action, Name: name, Detail: detail})
}

func (p *plan) warn(format string, args ...any) {
	p.out.Warnings = append(p.out.Warnings, fmt.Sprintf(format, args...))
}

func (p *plan) block(format string, args ...any) {
	p.out.Blockers = append(p.out.Blockers, fmt.Sprintf(format, args...))
}

func (p *plan) onCloudflare() bool {
	return p.out.GetZone().GetProvider() == gateonv1.DnsProvider_DNS_PROVIDER_CLOUDFLARE
}

// canAct reports whether the token can see the zone, which issuing an
// Origin CA certificate and keeping the record both need.
func (p *plan) canAct() bool { return p.out.GetZone().GetZoneId() != "" }

// Plan says what publishing req would do. It changes nothing.
func (s *Service) Plan(ctx context.Context, req *gateonv1.PublishRequest) (*gateonv1.PublishPlan, error) {
	p, err := s.plan(ctx, req)
	if err != nil {
		return nil, err
	}
	return p.out, nil
}

func (s *Service) plan(ctx context.Context, req *gateonv1.PublishRequest) (*plan, error) {
	sp, err := normalize(req)
	if err != nil {
		return nil, err
	}
	p := &plan{s: sp, out: &gateonv1.PublishPlan{}}
	p.out.Zone = s.d.Zones.Detect(ctx, sp.host)
	// Accepting only Cloudflare means something only for a zone Cloudflare
	// serves; elsewhere every visitor connects directly, and requiring
	// Cloudflare's client certificate would refuse them all.
	if !p.onCloudflare() {
		sp.restrict = false
	}
	sp.zonePull = sp.restrict && s.zonePullReady(ctx, p)
	s.planCertificate(ctx, p)
	s.planService(ctx, p)
	s.planPolicies(ctx, p)
	s.planRoute(ctx, p)
	s.planDNS(ctx, p)
	s.planWarnings(ctx, p)
	p.out.PlanHash = hashOf(p)
	return p, nil
}

// hashOf fingerprints what applying p would do: the request as checked, and
// every step. A changed zone, record or existing object changes a step.
func hashOf(p *plan) string {
	h := sha256.New()
	b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(p.s.req)
	h.Write(b)
	fmt.Fprintf(h, "|%s|%s|%s|%v", p.out.GetCertificateSource(), p.out.GetZone().GetZoneId(), p.address, p.entrypoints)
	for _, st := range p.out.GetSteps() {
		fmt.Fprintf(h, "|%s:%s:%s", st.GetKind(), st.GetAction(), st.GetName())
	}
	fmt.Fprintf(h, "|%d", len(p.out.GetBlockers()))
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// depthBelowZone is how many labels host has below zone.
func depthBelowZone(host, zone string) int {
	if zone == "" || !strings.HasSuffix(host, "."+zone) {
		return 0
	}
	return strings.Count(strings.TrimSuffix(host, "."+zone), ".") + 1
}
