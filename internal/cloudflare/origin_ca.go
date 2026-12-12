// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
)

// Origin CA request types. ECC is gateon's default (ADR 0115).
const (
	OriginECC = "origin-ecc"
	OriginRSA = "origin-rsa"
)

// validValidityDays are the only lifetimes Cloudflare accepts.
var validValidityDays = []int{7, 30, 90, 365, 730, 1095, 5475}

// OriginCertRequest asks Cloudflare to sign csrPEM for hostnames.
type OriginCertRequest struct {
	CSR          string   `json:"csr"`
	Hostnames    []string `json:"hostnames"`
	RequestType  string   `json:"request_type"`
	ValidityDays int      `json:"requested_validity"`
}

// OriginCert is a certificate Cloudflare signed.
type OriginCert struct {
	ID          string   `json:"id"`
	Certificate string   `json:"certificate"`
	Hostnames   []string `json:"hostnames"`
	ExpiresOn   string   `json:"expires_on"`
	RequestType string   `json:"request_type"`
}

// CreateOriginCert issues an Origin CA certificate. It needs the token's
// Zone · SSL and Certificates · Edit permission; the Origin CA key that once
// also worked was retired by Cloudflare on 2026-09-30.
func (c *Client) CreateOriginCert(ctx context.Context, r OriginCertRequest) (OriginCert, error) {
	if err := r.validate(); err != nil {
		return OriginCert{}, err
	}
	var cert OriginCert
	err := c.do(ctx, call{method: http.MethodPost, path: "/certificates", body: r, out: &cert})
	return cert, err
}

// RevokeOriginCert revokes a certificate gateon issued and no longer uses.
func (c *Client) RevokeOriginCert(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("cloudflare: certificate id is required")
	}
	return c.do(ctx, call{method: http.MethodDelete, path: "/certificates/" + url.PathEscape(id)})
}

func (r OriginCertRequest) validate() error {
	switch {
	case r.CSR == "":
		return errors.New("cloudflare: a CSR is required")
	case len(r.Hostnames) == 0 || len(r.Hostnames) > 100:
		return errors.New("cloudflare: between 1 and 100 hostnames are required")
	case r.RequestType != OriginECC && r.RequestType != OriginRSA:
		return errors.New("cloudflare: request type must be origin-ecc or origin-rsa")
	case !slices.Contains(validValidityDays, r.ValidityDays):
		return errors.New("cloudflare: validity must be 7, 30, 90, 365, 730, 1095 or 5475 days")
	}
	return nil
}
