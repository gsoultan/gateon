// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"os"
	"path/filepath"

	"github.com/gsoultan/gateon/internal/logger"
)

// maxSynced bounds one sync: managed certificates are one per published
// host, and a gateway with more than this many is past what one pass should
// read.
const maxSynced = 10 * MaxPageSize

// Sync writes every managed certificate whose file on this node differs from
// the database, and reloads once if any did. It returns how many it wrote.
func (r *Renewer) Sync(ctx context.Context) int {
	store := r.store()
	if store == nil || r.Dir == "" {
		return 0
	}
	written := 0
	for page := 0; page*MaxPageSize < maxSynced; page++ {
		certs, total, err := store.List(ctx, page, MaxPageSize)
		if err != nil {
			logger.L.LogWarn("managed certificates: sync failed", "error", err)
			break
		}
		written += r.syncPage(ctx, store, certs)
		if (page+1)*MaxPageSize >= total {
			break
		}
	}
	if written > 0 && r.Reload != nil {
		r.Reload()
	}
	return written
}

func (r *Renewer) syncPage(ctx context.Context, store *Store, certs []Certificate) int {
	written := 0
	for _, c := range certs {
		if !c.Issuer.Served() {
			continue
		}
		onDisk, err := os.ReadFile(filepath.Join(r.Dir, c.ID+".crt"))
		if err == nil && string(onDisk) == c.CertPEM {
			continue
		}
		full, err := store.Get(ctx, c.ID)
		if err != nil {
			logger.L.LogWarn("managed certificates: sync could not read", "id", c.ID, "error", err)
			continue
		}
		if _, err := WriteFiles(r.Dir, full); err != nil {
			logger.L.LogWarn("managed certificates: sync could not write", "id", c.ID, "error", err)
			continue
		}
		written++
	}
	return written
}
