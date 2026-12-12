// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

type fakeObtainer struct {
	fail    bool
	issued  int
	revoked []string
}

func (f *fakeObtainer) Issue(_ context.Context, c Certificate) (Certificate, error) {
	if f.fail {
		return Certificate{}, errors.New("cloudflare: rate limited")
	}
	f.issued++
	c.CertPEM, c.KeyPEM, c.ProviderCertID = "NEW", "NEWKEY", "cf-new"
	c.NotAfter = time.Now().UTC().Add(365 * day)
	c.RenewAfter = c.NotAfter.Add(-renewBefore)
	return c, nil
}

func (f *fakeObtainer) Revoke(_ context.Context, c Certificate) error {
	f.revoked = append(f.revoked, c.ProviderCertID)
	return nil
}

func TestPassRenewsDueCertificatesAndRevokesTheOldOnes(t *testing.T) {
	s, _ := openStore(t, filepath.Join(t.TempDir(), "certs.db"))
	ctx := context.Background()
	due, _ := s.Add(ctx, sample(-time.Hour))
	notDue, _ := s.Add(ctx, sample(30*day))
	ob := &fakeObtainer{}
	var told []string
	r := &Renewer{Store: s, Issuer: ob, Renewed: func(_ context.Context, c Certificate) { told = append(told, c.ID) }}
	if n := r.Pass(ctx); n != 1 {
		t.Fatalf("renewed %d, want 1", n)
	}
	got, _ := s.Get(ctx, due.ID)
	if got.CertPEM != "NEW" || got.KeyPEM != "NEWKEY" || len(told) != 1 || told[0] != due.ID {
		t.Fatalf("got %+v, told %v", got, told)
	}
	if len(ob.revoked) != 1 || ob.revoked[0] != "cf1" {
		t.Fatalf("revoked %v", ob.revoked)
	}
	if other, _ := s.Get(ctx, notDue.ID); other.CertPEM != "CERT" {
		t.Fatal("renewed a certificate that was not due")
	}
}

func TestPassKeepsServingAfterAFailure(t *testing.T) {
	onEachEngine(t, func(t *testing.T, s *Store, _ *sql.DB) {
		ctx := context.Background()
		c, _ := s.Add(ctx, sample(-time.Hour))
		ob := &fakeObtainer{fail: true}
		if n := (&Renewer{Store: s, Issuer: ob}).Pass(ctx); n != 0 {
			t.Fatalf("renewed %d", n)
		}
		got, _ := s.Get(ctx, c.ID)
		if got.CertPEM != "CERT" || got.LastError == "" || len(ob.revoked) != 0 {
			t.Fatalf("after failed renewal: %+v, revoked %v", got, ob.revoked)
		}
	})
}

func TestPassIsBoundedAndSkipsWithoutTheLock(t *testing.T) {
	s, _ := openStore(t, filepath.Join(t.TempDir(), "certs.db"))
	ctx := context.Background()
	for range renewPerPass + 2 {
		_, _ = s.Add(ctx, sample(-time.Hour))
	}
	ob := &fakeObtainer{}
	locked := &Renewer{Store: s, Issuer: ob, Lock: func(context.Context) (func(), bool) { return nil, false }}
	if n := locked.Pass(ctx); n != 0 || ob.issued != 0 {
		t.Fatalf("renewed %d without the lock", n)
	}
	if n := (&Renewer{Store: s, Issuer: ob}).Pass(ctx); n != renewPerPass {
		t.Fatalf("renewed %d in one pass, want %d", n, renewPerPass)
	}
}
