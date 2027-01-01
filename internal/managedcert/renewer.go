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

// Renewer renews managed certificates before they expire and keeps this
// node's copies of them current.
type Renewer struct {
	// Store returns the store, or nil while there is no database yet (before
	// first-run setup); a pass then does nothing.
	Store  func() *Store
	Issuer Obtainer
	// Dir is where this node writes certificate files for its listeners.
	Dir string
	// Reload is called after a file changed, so handshakes read the new one.
	Reload func()
	// Lock, when set, is taken for renewing so that one replica renews; false
	// means another replica holds it. Optional.
	Lock func(ctx context.Context) (release func(), ok bool)
}

// Run syncs and renews every hour, with jitter, until ctx ends. Every node
// syncs, so a certificate one replica renewed reaches the others' files.
func (r *Renewer) Run(ctx context.Context) {
	r.Sync(ctx)
	for {
		wait := renewInterval + rand.N(renewJitter) // #nosec G404 -- jitter, not a secret
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		r.Sync(ctx)
		r.Pass(ctx)
	}
}

// Pass renews at most renewPerPass due certificates and returns how many it
// renewed. A failure is recorded and logged; the certificate keeps being
// served until it expires.
func (r *Renewer) Pass(ctx context.Context) int {
	store := r.store()
	if store == nil {
		return 0
	}
	if r.Lock != nil {
		release, ok := r.Lock(ctx)
		if !ok {
			return 0
		}
		defer release()
	}
	due, err := store.Due(ctx, time.Now(), renewPerPass)
	if err != nil {
		logger.L.LogWarn("managed certificates: listing due renewals failed", "error", err)
		return 0
	}
	renewed := 0
	for _, c := range due {
		if r.renew(ctx, store, c) {
			renewed++
		}
	}
	return renewed
}

func (r *Renewer) store() *Store {
	if r.Store == nil {
		return nil
	}
	return r.Store()
}

func (r *Renewer) renew(ctx context.Context, store *Store, c Certificate) bool {
	ctx, cancel := context.WithTimeout(ctx, renewTimeout)
	defer cancel()
	fresh, err := r.Issuer.Issue(ctx, c)
	if err == nil {
		fresh.ID = c.ID
		err = store.Renewed(ctx, fresh)
	}
	if err != nil {
		logger.L.LogWarn("managed certificate renewal failed; the current one is served until it expires",
			"id", c.ID, "hosts", c.Hosts, "not_after", c.NotAfter, "error", err)
		if ferr := store.Failed(ctx, c.ID, err.Error()); ferr != nil {
			logger.L.LogWarn("managed certificates: recording a failed renewal failed", "id", c.ID, "error", ferr)
		}
		return false
	}
	r.install(fresh)
	// The replaced certificate is revoked once its successor is stored and
	// served, so a leaked old key stops working; failing to is logged.
	if rv, ok := r.Issuer.(revoker); ok && c.ProviderCertID != "" && c.ProviderCertID != fresh.ProviderCertID {
		if err := rv.Revoke(ctx, c); err != nil {
			logger.L.LogWarn("managed certificates: revoking the replaced certificate failed", "id", c.ID, "error", err)
		}
	}
	return true
}

// install writes c's files and reloads, when a directory is configured.
func (r *Renewer) install(c Certificate) {
	if r.Dir == "" || !c.Issuer.Served() {
		return
	}
	if _, err := WriteFiles(r.Dir, c); err != nil {
		logger.L.LogWarn("managed certificates: writing files failed", "id", c.ID, "error", err)
		return
	}
	if r.Reload != nil {
		r.Reload()
	}
}
