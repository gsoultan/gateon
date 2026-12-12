// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/gsoultan/gateon/internal/logger"
)

const (
	// renewInterval is how often the renewer looks for due certificates.
	renewInterval = time.Hour
	// renewJitter spreads replicas' passes apart.
	renewJitter = 10 * time.Minute
	// renewPerPass bounds the work, and the API calls, of one pass.
	renewPerPass = 4
	// renewTimeout bounds one renewal.
	renewTimeout = 2 * time.Minute
)

// Obtainer obtains a fresh certificate like c: same hosts, key type and
// zone.
type Obtainer interface {
	Issue(ctx context.Context, c Certificate) (Certificate, error)
}

// revoker is an Obtainer that can also revoke a certificate it replaced.
type revoker interface {
	Revoke(ctx context.Context, c Certificate) error
}

// Renewer renews managed certificates before they expire.
type Renewer struct {
	Store  *Store
	Issuer Obtainer
	// Renewed is told about each certificate that was renewed, to write its
	// files and reload TLS. Optional.
	Renewed func(ctx context.Context, c Certificate)
	// Lock, when set, is taken for a pass so that one replica renews; false
	// means another replica holds it. Optional.
	Lock func(ctx context.Context) (release func(), ok bool)
}

// Run renews due certificates every hour, with jitter, until ctx ends.
func (r *Renewer) Run(ctx context.Context) {
	for {
		wait := renewInterval + rand.N(renewJitter) // #nosec G404 -- jitter, not a secret
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		r.Pass(ctx)
	}
}

// Pass renews at most renewPerPass due certificates and returns how many it
// renewed. A failure is recorded and logged; the certificate keeps being
// served until it expires.
func (r *Renewer) Pass(ctx context.Context) int {
	if r.Lock != nil {
		release, ok := r.Lock(ctx)
		if !ok {
			return 0
		}
		defer release()
	}
	due, err := r.Store.Due(ctx, time.Now(), renewPerPass)
	if err != nil {
		logger.L.LogWarn("managed certificates: listing due renewals failed", "error", err)
		return 0
	}
	renewed := 0
	for _, c := range due {
		if r.renew(ctx, c) {
			renewed++
		}
	}
	return renewed
}

func (r *Renewer) renew(ctx context.Context, c Certificate) bool {
	ctx, cancel := context.WithTimeout(ctx, renewTimeout)
	defer cancel()
	fresh, err := r.Issuer.Issue(ctx, c)
	if err == nil {
		fresh.ID = c.ID
		err = r.Store.Renewed(ctx, fresh)
	}
	if err != nil {
		logger.L.LogWarn("managed certificate renewal failed; the current one is served until it expires",
			"id", c.ID, "hosts", c.Hosts, "not_after", c.NotAfter, "error", err)
		if ferr := r.Store.Failed(ctx, c.ID, err.Error()); ferr != nil {
			logger.L.LogWarn("managed certificates: recording a failed renewal failed", "id", c.ID, "error", ferr)
		}
		return false
	}
	if r.Renewed != nil {
		r.Renewed(ctx, fresh)
	}
	// The replaced certificate is revoked once its successor is stored, so a
	// leaked old key stops working; failing to is logged, not fatal.
	if rv, ok := r.Issuer.(revoker); ok && c.ProviderCertID != "" && c.ProviderCertID != fresh.ProviderCertID {
		if err := rv.Revoke(ctx, c); err != nil {
			logger.L.LogWarn("managed certificates: revoking the replaced certificate failed", "id", c.ID, "error", err)
		}
	}
	return true
}
