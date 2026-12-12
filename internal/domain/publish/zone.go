// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package publish turns "this host, this upstream" into a route, a service,
// policies, a certificate and a DNS record, in one step (ADR 0115).
package publish

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/gsoultan/gateon/internal/cloudflare"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// nsLookupTimeout bounds the nameserver fallback; a slow resolver must not
// hold a plan open.
const nsLookupTimeout = 5 * time.Second

// cloudflareNSSuffix ends every nameserver Cloudflare assigns to a full-setup
// zone.
const cloudflareNSSuffix = ".ns.cloudflare.com"

// ZoneDetector finds out who serves a host's zone. It is safe for concurrent
// use when its functions are.
type ZoneDetector struct {
	// Cloudflare returns a client for the saved token, or nil when none is
	// saved.
	Cloudflare func() *cloudflare.Client
	// LookupNS defaults to net.DefaultResolver.LookupNS.
	LookupNS func(ctx context.Context, name string) ([]*net.NS, error)
}

// Detect reports who serves host's zone. It asks Cloudflare's API first,
// which finds subdomain and partial-setup zones, and falls back to the
// registrable domain's nameservers, which can tell that a zone is on
// Cloudflare but not act on it (ADR 0115, section 2). It never fails: what
// it could not find out is in the evidence.
func (d ZoneDetector) Detect(ctx context.Context, host string) *gateonv1.ZoneDetection {
	host = cloudflare.NormalizeHost(host)
	names := cloudflare.Candidates(host)
	if len(names) == 0 {
		return &gateonv1.ZoneDetection{Provider: gateonv1.DnsProvider_DNS_PROVIDER_UNKNOWN,
			Evidence: host + " is not a public host name."}
	}
	var apiNote string
	if cf := d.client(); cf != nil {
		det, note := d.fromAPI(ctx, cf, host)
		if det != nil {
			return det
		}
		apiNote = note
	} else {
		apiNote = "No Cloudflare API token is saved."
	}
	return d.fromNameservers(ctx, names[len(names)-1], apiNote)
}

func (d ZoneDetector) client() *cloudflare.Client {
	if d.Cloudflare == nil {
		return nil
	}
	return d.Cloudflare()
}

// fromAPI returns a detection when the token can see an active zone for
// host, or a note saying why it could not be used.
func (d ZoneDetector) fromAPI(ctx context.Context, cf *cloudflare.Client, host string) (*gateonv1.ZoneDetection, string) {
	z, ok, err := cf.FindZoneForHost(ctx, host)
	switch {
	case err != nil:
		return nil, "The Cloudflare API could not be asked (" + err.Error() + ")."
	case !ok:
		return nil, "The Cloudflare API token cannot see a zone for " + host + "."
	case !z.Active():
		return nil, "Cloudflare zone " + z.Name + " is " + z.Status + ", so its nameservers have not moved yet."
	}
	det := &gateonv1.ZoneDetection{
		Provider: gateonv1.DnsProvider_DNS_PROVIDER_CLOUDFLARE,
		ZoneName: z.Name, ZoneId: z.ID, ZoneType: z.Type, ZoneStatus: z.Status,
		Evidence: "Found Cloudflare zone " + z.Name + " through the API token.",
	}
	// Both reads are best-effort: a token without Zone Settings · Read still
	// publishes, and the plan says what it could not read.
	if mode, err := cf.SSLMode(ctx, z.ID); err == nil {
		det.SslMode = mode
	}
	if recs, err := cf.FindDNSRecords(ctx, z.ID, host); err == nil && len(recs) > 0 {
		det.RecordExists, det.RecordProxied, det.RecordContent = true, recs[0].Proxied, recs[0].Content
	}
	return det, ""
}

// fromNameservers decides from apex's NS records. apiNote says why the API
// did not answer, and is kept in the evidence.
func (d ZoneDetector) fromNameservers(ctx context.Context, apex, apiNote string) *gateonv1.ZoneDetection {
	lookup := d.LookupNS
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNS
	}
	ctx, cancel := context.WithTimeout(ctx, nsLookupTimeout)
	defer cancel()
	ns, err := lookup(ctx, apex)
	det := &gateonv1.ZoneDetection{ZoneName: apex, Provider: gateonv1.DnsProvider_DNS_PROVIDER_UNKNOWN}
	if err != nil || len(ns) == 0 {
		det.Evidence = strings.TrimSpace(apiNote + " The nameservers of " + apex + " could not be looked up.")
		return det
	}
	onCloudflare := true
	for _, n := range ns {
		host := strings.TrimSuffix(strings.ToLower(n.Host), ".")
		det.NameServers = append(det.NameServers, host)
		onCloudflare = onCloudflare && strings.HasSuffix(host, cloudflareNSSuffix)
	}
	if onCloudflare {
		det.Provider = gateonv1.DnsProvider_DNS_PROVIDER_CLOUDFLARE
		det.Evidence = strings.TrimSpace(apiNote + " The nameservers of " + apex +
			" are Cloudflare's, but the gateway cannot act on the zone without a token that can see it.")
		return det
	}
	det.Provider = gateonv1.DnsProvider_DNS_PROVIDER_OTHER
	det.Evidence = strings.TrimSpace(apiNote + " The nameservers of " + apex + " are not Cloudflare's.")
	return det
}
