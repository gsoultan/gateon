// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"fmt"
)

// ByIssuer renews each certificate with the issuer that signed it. A
// certificate whose issuer has no entry fails its renewal, which is
// recorded and logged; it is never sent to another issuer, so a
// certificate is not silently re-signed by a different authority.
type ByIssuer map[Issuer]Obtainer

// Issue obtains a fresh certificate like c from c's own issuer.
func (b ByIssuer) Issue(ctx context.Context, c Certificate) (Certificate, error) {
	o, ok := b[c.Issuer]
	if !ok {
		return Certificate{}, fmt.Errorf("no issuer renews %q certificates", c.Issuer)
	}
	return o.Issue(ctx, c)
}

// Revoke revokes c with its own issuer, when that issuer can revoke.
func (b ByIssuer) Revoke(ctx context.Context, c Certificate) error {
	if rv, ok := b[c.Issuer].(revoker); ok {
		return rv.Revoke(ctx, c)
	}
	return nil
}
