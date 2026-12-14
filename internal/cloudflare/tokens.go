// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package cloudflare

import (
	"context"
	"net/http"
	"net/url"
)

// TokenStatus is what Cloudflare says about the configured token.
type TokenStatus struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// Active reports whether the token can be used.
func (s TokenStatus) Active() bool { return s.Status == statusActive }

// VerifyToken asks Cloudflare whether the token is valid. A user token is
// verified at /user/tokens/verify; an account-owned token only at
// /accounts/{id}/tokens/verify, so accountID selects the second form.
func (c *Client) VerifyToken(ctx context.Context, accountID string) (TokenStatus, error) {
	path := "/user/tokens/verify"
	if accountID != "" {
		path = "/accounts/" + url.PathEscape(accountID) + "/tokens/verify"
	}
	var st TokenStatus
	err := c.do(ctx, call{method: http.MethodGet, path: path, out: &st})
	return st, err
}
