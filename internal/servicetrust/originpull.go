// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package servicetrust

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gsoultan/gateon/internal/cloudflare"
	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/tls/serviceca"
)

// The origin-pull CA signs the certificate each Cloudflare zone presents to
// the gateway (ADR 0115, phase 3). Cloudflare's shared origin-pull
// certificate proves a connection came through Cloudflare, from any of its
// customers; a certificate signed by this CA proves it came through one of
// the zones this gateway uploaded one to. It lives in the service CA's
// table as a second row and signs nothing else, so a certificate the service
// CA issued is never accepted as Cloudflare's, nor the other way round.
const (
	originPullCAID   = "cloudflare-origin-pull"
	originPullCAName = "Gateon Cloudflare origin-pull CA"
	// OriginPullCAFile is the CA certificate's file under Dir, which the
	// route's client authority names.
	OriginPullCAFile = "origin-pull-ca.crt"
	// originPullRenewBefore is when a zone's certificate is renewed.
	originPullRenewBefore = 30 * 24 * time.Hour
	// activeWait bounds how long an upload may stay pending. It is waited
	// for so that a renewal never deletes the certificate Cloudflare is
	// presenting before its successor is presented.
	activeWait = 90 * time.Second
	activePoll = 3 * time.Second
)

// ErrOriginPullNoKey is why the zone's own origin-pull certificate cannot be
// used on a gateway with no encryption key.
var ErrOriginPullNoKey = errors.New("the zone's own origin-pull certificate needs GATEON_ENCRYPTION_KEY, " +
	"so that the key of the CA that signs it is never stored in the clear")

// OriginPullCAPath is where every node writes the origin-pull CA.
func OriginPullCAPath() string { return filepath.Join(Dir(), OriginPullCAFile) }

// OriginPullCA returns the origin-pull CA certificate, creating the CA the
// first time. It never returns the key.
func (t *Trust) OriginPullCA(ctx context.Context) (string, error) {
	rec, err := t.ensureNamed(ctx, originPullCAID, originPullCAName)
	return rec.CertPem, err
}

// ExistingOriginPullCA returns the origin-pull CA certificate when it has
// been created; it never creates one.
func (t *Trust) ExistingOriginPullCA(ctx context.Context) (string, bool, error) {
	rec, ok, err := t.rows.caGetID(ctx, originPullCAID)
	return rec.CertPem, ok, err
}

// IssueOriginPull issues zone's origin-pull certificate. It never creates
// the CA: an upload happens after publishing created it, and a renewal from
// a CA that has gone would leave every route that trusts the old one shut.
func (t *Trust) IssueOriginPull(ctx context.Context, zoneID, zoneName string) (serviceca.Issued, error) {
	rec, ok, err := t.rows.caGetID(ctx, originPullCAID)
	if err != nil {
		return serviceca.Issued{}, err
	}
	if !ok {
		return serviceca.Issued{}, errors.New("there is no origin-pull CA to sign the zone's certificate")
	}
	ca, err := authority(rec)
	if err != nil {
		return serviceca.Issued{}, err
	}
	return ca.IssueOriginPull(t.now().UTC(), zoneID, zoneName)
}

// ensureNamed is ensure for a CA other than the service CA: the same
// creation, under its own id and name, and with no revocation list, since
// nothing it signs is ever revoked one by one; a zone's certificate is
// replaced at Cloudflare instead.
func (t *Trust) ensureNamed(ctx context.Context, id, name string) (caRecord, error) {
	if rec, ok, err := t.rows.caGetID(ctx, id); err != nil || ok {
		return rec, err
	}
	now := t.now().UTC()
	certPEM, keyPEM, err := serviceca.NewNamedAuthority(now, name)
	if err != nil {
		return caRecord{}, err
	}
	sealed, err := config.EncryptStrict(keyPEM)
	if err != nil {
		if errors.Is(err, config.ErrEncryptionKeyMissing) {
			return caRecord{}, ErrOriginPullNoKey
		}
		return caRecord{}, err
	}
	rec := caRecord{ID: id, CertPem: certPEM, KeyPem: sealed, CreatedAt: now, UpdatedAt: now}
	if err := t.rows.caInsert(ctx, &rec); err != nil {
		if again, ok, gerr := t.rows.caGetID(ctx, id); gerr == nil && ok {
			return again, nil
		}
		return caRecord{}, fmt.Errorf("store %s: %w", name, err)
	}
	return rec, nil
}

// OriginPullIssuer obtains a zone's origin-pull certificate: signs it with
// the origin-pull CA and uploads it, with its key, to the zone. It
// implements managedcert's issuer and revoker, so the renewer renews it and
// removes the upload it replaced.
type OriginPullIssuer struct {
	Trust      func() *Trust
	Cloudflare func() *cloudflare.Client
}

// Issue signs and uploads a fresh certificate for want's zone, and returns
// once Cloudflare presents it.
func (o OriginPullIssuer) Issue(ctx context.Context, want managedcert.Certificate) (managedcert.Certificate, error) {
	t, cf := o.trust(), o.client()
	switch {
	case t == nil:
		return managedcert.Certificate{}, errNoTrust
	case cf == nil:
		return managedcert.Certificate{}, cloudflare.ErrNoToken
	case want.ZoneID == "" || len(want.Hosts) != 1:
		return managedcert.Certificate{}, errors.New("an origin-pull certificate names one zone")
	}
	issued, err := t.IssueOriginPull(ctx, want.ZoneID, want.Hosts[0])
	if err != nil {
		return managedcert.Certificate{}, err
	}
	up, err := cf.UploadOriginPullCert(ctx, want.ZoneID, issued.CertPEM, issued.KeyPEM)
	if err != nil {
		return managedcert.Certificate{}, fmt.Errorf("uploading the origin-pull certificate: %w", err)
	}
	if err := waitActive(ctx, cf, want.ZoneID, up); err != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), activePoll*5)
		defer cancel()
		_ = cf.DeleteOriginPullCert(cctx, want.ZoneID, up.ID)
		return managedcert.Certificate{}, err
	}
	want.Issuer, want.KeyType, want.ProviderCertID = managedcert.IssuerGateonOriginPull, managedcert.KeyECDSAP256, up.ID
	want.CertPEM, want.KeyPEM = issued.CertPEM, issued.KeyPEM
	want.NotAfter, want.RenewAfter = issued.NotAfter, issued.NotAfter.Add(-originPullRenewBefore)
	return want, nil
}

// Revoke removes c's upload from its zone. It is called for the
// certificate a renewal replaced, once its successor is presented, and to
// undo a publish.
func (o OriginPullIssuer) Revoke(ctx context.Context, c managedcert.Certificate) error {
	cf := o.client()
	if cf == nil {
		return cloudflare.ErrNoToken
	}
	return cf.DeleteOriginPullCert(ctx, c.ZoneID, c.ProviderCertID)
}

func (o OriginPullIssuer) trust() *Trust {
	if o.Trust == nil {
		return nil
	}
	return o.Trust()
}

func (o OriginPullIssuer) client() *cloudflare.Client {
	if o.Cloudflare == nil {
		return nil
	}
	return o.Cloudflare()
}

// waitActive polls the upload until Cloudflare presents it.
func waitActive(ctx context.Context, cf *cloudflare.Client, zoneID string, up cloudflare.OriginPullCert) error {
	ctx, cancel := context.WithTimeout(ctx, activeWait)
	defer cancel()
	for !up.Active() {
		select {
		case <-ctx.Done():
			return fmt.Errorf("cloudflare had not started presenting the zone's origin-pull certificate (%s)", up.Status)
		case <-time.After(activePoll):
		}
		var err error
		if up, err = cf.GetOriginPullCert(ctx, zoneID, up.ID); err != nil {
			return fmt.Errorf("reading the origin-pull certificate's status: %w", err)
		}
	}
	return nil
}

// writeOriginPullCA writes the origin-pull CA under dir when it exists.
func writeOriginPullCA(ctx context.Context, t *Trust, dir string) error {
	certPEM, ok, err := t.ExistingOriginPullCA(ctx)
	if err != nil || !ok {
		return err
	}
	return WriteOriginPullCA(dir, certPEM)
}

// WriteOriginPullCA writes certPEM as the origin-pull CA file under dir,
// when it differs from what is there.
func WriteOriginPullCA(dir, certPEM string) error {
	if certPEM == "" {
		return errors.New("origin-pull CA has nothing to write")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return writeIfChanged(filepath.Join(dir, OriginPullCAFile), certPEM)
}

// OriginPullFiles is the origin-pull CA as publishing uses it: whether it
// can be, and installing it on this node.
type OriginPullFiles struct {
	Trust func() *Trust
	// Dir is where the CA certificate is written; every node's Keeper
	// writes the same file there.
	Dir string
}

// Available is nil when the CA exists or can be created.
func (o OriginPullFiles) Available(ctx context.Context) error {
	t := o.trust()
	if t == nil {
		return errNoTrust
	}
	if _, ok, err := t.ExistingOriginPullCA(ctx); err != nil || ok {
		return err
	}
	if _, err := config.EncryptStrict("probe"); err != nil {
		if errors.Is(err, config.ErrEncryptionKeyMissing) {
			return ErrOriginPullNoKey
		}
		return err
	}
	return nil
}

// Install creates the CA if there is none and writes its certificate.
func (o OriginPullFiles) Install(ctx context.Context) (string, error) {
	t := o.trust()
	if t == nil {
		return "", errNoTrust
	}
	certPEM, err := t.OriginPullCA(ctx)
	if err != nil {
		return "", err
	}
	if err := WriteOriginPullCA(o.Dir, certPEM); err != nil {
		return "", err
	}
	return filepath.Join(o.Dir, OriginPullCAFile), nil
}

func (o OriginPullFiles) trust() *Trust {
	if o.Trust == nil {
		return nil
	}
	return o.Trust()
}
