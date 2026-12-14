// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

// statusActive is the status Cloudflare gives a zone, token or certificate
// that is in use.
const statusActive = "active"

// OriginPullCert is a certificate uploaded for zone-level Authenticated
// Origin Pulls: Cloudflare presents it, instead of the certificate it shares
// between all its customers, to every origin of the zone that asks for one.
type OriginPullCert struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Issuer string `json:"issuer"`
}

// Active reports whether Cloudflare presents the certificate yet. A fresh
// upload is "pending_deployment" for a short while first.
func (c OriginPullCert) Active() bool { return c.Status == statusActive }

// UploadOriginPullCert uploads certPEM and its key for zoneID. Cloudflare
// needs the key, since it is the party that presents the certificate. It
// needs Zone · SSL and Certificates · Edit.
func (c *Client) UploadOriginPullCert(ctx context.Context, zoneID, certPEM, keyPEM string) (OriginPullCert, error) {
	if certPEM == "" || keyPEM == "" {
		return OriginPullCert{}, errors.New("cloudflare: an origin-pull certificate needs its certificate and key")
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/origin_tls_client_auth"
	var out OriginPullCert
	err := c.do(ctx, call{method: http.MethodPost, path: path,
		body: map[string]string{"certificate": certPEM, "private_key": keyPEM}, out: &out})
	return out, err
}

// GetOriginPullCert reads one uploaded origin-pull certificate.
func (c *Client) GetOriginPullCert(ctx context.Context, zoneID, id string) (OriginPullCert, error) {
	if id == "" {
		return OriginPullCert{}, errors.New("cloudflare: certificate id is required")
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/origin_tls_client_auth/" + url.PathEscape(id)
	var out OriginPullCert
	err := c.do(ctx, call{method: http.MethodGet, path: path, out: &out})
	return out, err
}

// DeleteOriginPullCert removes an uploaded origin-pull certificate.
func (c *Client) DeleteOriginPullCert(ctx context.Context, zoneID, id string) error {
	if id == "" {
		return errors.New("cloudflare: certificate id is required")
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/origin_tls_client_auth/" + url.PathEscape(id)
	return c.do(ctx, call{method: http.MethodDelete, path: path})
}
