// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

// DNSRecord is one record in a zone. Comment marks the records gateon
// created, so it never edits one an operator made by hand.
type DNSRecord struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl"`
	Comment string `json:"comment,omitempty"`
}

// ManagedComment is the comment on every DNS record gateon creates.
const ManagedComment = "managed by gateon"

// FindDNSRecords returns the A, AAAA and CNAME records named name in zoneID.
func (c *Client) FindDNSRecords(ctx context.Context, zoneID, name string) ([]DNSRecord, error) {
	q := url.Values{"name": {name}, "per_page": {"20"}}
	path := "/zones/" + url.PathEscape(zoneID) + "/dns_records?" + q.Encode()
	var all []DNSRecord
	if err := c.do(ctx, call{method: http.MethodGet, path: path, out: &all}); err != nil {
		return nil, err
	}
	out := all[:0]
	for _, r := range all {
		if r.Type == "A" || r.Type == "AAAA" || r.Type == "CNAME" {
			out = append(out, r)
		}
	}
	return out, nil
}

// CreateDNSRecord adds rec to zoneID and returns it with its ID.
func (c *Client) CreateDNSRecord(ctx context.Context, zoneID string, rec DNSRecord) (DNSRecord, error) {
	if rec.TTL == 0 {
		rec.TTL = 1 // automatic
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/dns_records"
	var out DNSRecord
	err := c.do(ctx, call{method: http.MethodPost, path: path, body: rec, out: &out})
	return out, err
}

// DeleteDNSRecord removes a record, used to roll back a publish.
func (c *Client) DeleteDNSRecord(ctx context.Context, zoneID, id string) error {
	if id == "" {
		return errors.New("cloudflare: record id is required")
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/dns_records/" + url.PathEscape(id)
	return c.do(ctx, call{method: http.MethodDelete, path: path})
}
