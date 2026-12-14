// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package servicetrust

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/gsoultan/gateon/internal/managedcert"
)

// Names of the files each node writes from the database. The gateway's
// backend TLS reads them: the CA to verify an instance, the list to refuse a
// revoked one.
const (
	caFile  = "ca.crt"
	crlFile = "ca.crl"
)

// keepInterval is how often every node re-reads the CA row. A revocation
// made on another replica reaches this node's file within it; the row is
// small and the read takes no lock.
const keepInterval = time.Minute

// Dir is where each node writes the service CA certificate and its
// revocation list.
func Dir() string { return filepath.Join(config.DataDir(), "certs", "service-trust") }

// Files are where the CA certificate and revocation list are written.
type Files struct {
	CAPath  string
	CRLPath string
}

// FilesIn names the files under dir.
func FilesIn(dir string) Files {
	return Files{CAPath: filepath.Join(dir, caFile), CRLPath: filepath.Join(dir, crlFile)}
}

// WriteFiles writes the CA certificate and revocation list under dir (0700),
// each atomically, and only when it differs from what is there: the
// gateway's reloader re-reads a file whose stamp changed.
func WriteFiles(dir, certPEM, crlPEM string) (Files, error) {
	if certPEM == "" || crlPEM == "" {
		return Files{}, fmt.Errorf("service CA has nothing to write")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Files{}, fmt.Errorf("create %s: %w", dir, err)
	}
	f := FilesIn(dir)
	if err := writeIfChanged(f.CAPath, certPEM); err != nil {
		return Files{}, err
	}
	if err := writeIfChanged(f.CRLPath, crlPEM); err != nil {
		return Files{}, err
	}
	return f, nil
}

func writeIfChanged(path, content string) error {
	if got, err := os.ReadFile(path); err == nil && string(got) == content { // #nosec G304 -- our own path
		return nil
	}
	return managedcert.WriteAtomic(path, content)
}

// Keeper keeps every node's CA and revocation list files current, and
// re-signs the list before it goes stale. Replicas need no lock between
// them: re-signing takes the CA row for update, and the loser of a race
// finds the list already fresh.
type Keeper struct {
	// Trust returns the service CA, or nil before first-run setup.
	Trust func() *Trust
	// Dir is where the files are written.
	Dir string
}

// Run keeps the files until ctx ends.
func (k *Keeper) Run(ctx context.Context) {
	for {
		k.Pass(ctx)
		wait := keepInterval + rand.N(keepInterval/4) // #nosec G404 -- jitter, not a secret
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Pass re-signs the list if it is due and writes both files. It does
// nothing until the CA exists: a node writing files never creates one.
func (k *Keeper) Pass(ctx context.Context) {
	if k.Trust == nil {
		return
	}
	t := k.Trust()
	if t == nil {
		return
	}
	if _, err := t.ResignIfDue(ctx); err != nil {
		logger.L.LogWarn("service CA: re-signing the revocation list failed; it is retried every minute", "error", err)
	}
	if err := writeOriginPullCA(ctx, t, k.Dir); err != nil {
		logger.L.LogWarn("origin-pull CA: writing its file failed", "dir", k.Dir, "error", err)
	}
	certPEM, crlPEM, ok, err := t.Existing(ctx)
	if err != nil {
		logger.L.LogWarn("service CA: reading it failed", "error", err)
		return
	}
	if !ok {
		return
	}
	if _, err := WriteFiles(k.Dir, certPEM, crlPEM); err != nil {
		logger.L.LogWarn("service CA: writing its files failed", "dir", k.Dir, "error", err)
	}
}
