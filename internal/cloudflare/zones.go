// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package cloudflare

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// maxZoneLookups bounds how many names FindZoneForHost tries, so a host with
// many labels cannot turn into many API calls.
const maxZoneLookups = 6

// Zone is the part of a Cloudflare zone that publishing reads.
type Zone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	// Type is "full", "partial" (CNAME setup) or "secondary".
	Type string `json:"type"`
}

// Active reports whether Cloudflare is serving the zone.
func (z Zone) Active() bool { return z.Status == "active" }

// FindZone returns the zone named exactly name, or ok=false when the token
// cannot see one.
func (c *Client) FindZone(ctx context.Context, name string) (Zone, bool, error) {
	q := url.Values{"name": {name}, "per_page": {"5"}}
	var zones []Zone
	err := c.do(ctx, call{method: http.MethodGet, path: "/zones?" + q.Encode(), out: &zones})
	if err != nil {
		return Zone{}, false, err
	}
	for _, z := range zones {
		if strings.EqualFold(z.Name, name) {
			return z, true, nil
		}
	}
	return Zone{}, false, nil
}

// FindZoneForHost walks host's parent names, most specific first, and
// returns the first zone the token can see, which is the longest match.
// app.eu.example.com tries app.eu.example.com, eu.example.com and
// example.com. Subdomain zones and partial (CNAME) setup zones are found here
// even though a nameserver lookup of the registrable domain would miss them.
func (c *Client) FindZoneForHost(ctx context.Context, host string) (Zone, bool, error) {
	for _, name := range Candidates(host) {
		z, ok, err := c.FindZone(ctx, name)
		if err != nil || ok {
			return z, ok, err
		}
	}
	return Zone{}, false, nil
}

// Candidates lists the names that could be host's zone, most specific first,
// from host up to its registrable domain and never past it: a zone cannot be
// "co.uk". It returns at most maxZoneLookups names, and none for a host that
// has no registrable domain.
func Candidates(host string) []string {
	host = NormalizeHost(host)
	apex, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return nil
	}
	labels := strings.Split(host, ".")
	var out []string
	for i := range labels {
		if labels[i] == "" {
			return nil
		}
		name := strings.Join(labels[i:], ".")
		out = append(out, name)
		if name == apex || len(out) == maxZoneLookups {
			break
		}
	}
	return out
}

// NormalizeHost lowercases host and drops a trailing dot and a leading
// wildcard label.
func NormalizeHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return strings.TrimPrefix(host, "*.")
}

// SSLMode returns the zone's SSL/TLS encryption mode: "off", "flexible",
// "full" or "strict". It needs Zone · Zone Settings · Read.
func (c *Client) SSLMode(ctx context.Context, zoneID string) (string, error) {
	var setting struct {
		Value string `json:"value"`
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/settings/ssl"
	err := c.do(ctx, call{method: http.MethodGet, path: path, out: &setting})
	return setting.Value, err
}
