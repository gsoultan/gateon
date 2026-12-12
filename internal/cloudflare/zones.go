// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package cloudflare

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

// maxZoneLookups bounds how many parent names FindZoneForHost tries, so a
// host with many labels cannot turn into many API calls.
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
// returns the first zone the token can see. app.eu.example.com tries
// app.eu.example.com, eu.example.com and example.com. A partial (CNAME)
// setup zone is found here even though a nameserver lookup would miss it.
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
// never a bare top-level label and at most maxZoneLookups names.
func Candidates(host string) []string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	host = strings.TrimPrefix(host, "*.")
	labels := strings.Split(host, ".")
	var out []string
	for i := 0; i+2 <= len(labels) && len(out) < maxZoneLookups; i++ {
		if labels[i] == "" {
			return nil
		}
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}
