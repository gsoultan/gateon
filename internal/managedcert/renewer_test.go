// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"database/sql"
	"errors"
	"os"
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
	dir := t.TempDir()
	r := &Renewer{Store: func() *Store { return s }, Issuer: ob, Dir: dir, Reload: func() { told = append(told, "reload") }}
	if n := r.Pass(ctx); n != 1 {
		t.Fatalf("renewed %d, want 1", n)
	}
	got, _ := s.Get(ctx, due.ID)
	if got.CertPEM != "NEW" || got.KeyPEM != "NEWKEY" || len(told) != 1 {
		t.Fatalf("got %+v, reloads %v", got, told)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, due.ID+".crt")); string(b) != "NEW" {
		t.Fatalf("file holds %q after renewal", b)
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
		if n := (&Renewer{Store: func() *Store { return s }, Issuer: ob}).Pass(ctx); n != 0 {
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
	locked := &Renewer{Store: func() *Store { return s }, Issuer: ob, Lock: func(context.Context) (func(), bool) { return nil, false }}
	if n := locked.Pass(ctx); n != 0 || ob.issued != 0 {
		t.Fatalf("renewed %d without the lock", n)
	}
	if n := (&Renewer{Store: func() *Store { return s }, Issuer: ob}).Pass(ctx); n != renewPerPass {
		t.Fatalf("renewed %d in one pass, want %d", n, renewPerPass)
	}
}

// TestSyncBringsAnotherReplicasRenewalToThisNode: a node whose files are
// missing or stale rewrites them from the database and reloads once; one
// already current writes nothing.
func TestSyncBringsAnotherReplicasRenewalToThisNode(t *testing.T) {
	s, _ := openStore(t, filepath.Join(t.TempDir(), "certs.db"))
	ctx := context.Background()
	a, _ := s.Add(ctx, sample(day))
	_, _ = s.Add(ctx, sample(day))
	reloads := 0
	r := &Renewer{Store: func() *Store { return s }, Dir: t.TempDir(), Reload: func() { reloads++ }}
	if n := r.Sync(ctx); n != 2 || reloads != 1 {
		t.Fatalf("first sync wrote %d, reloaded %d", n, reloads)
	}
	if n := r.Sync(ctx); n != 0 || reloads != 1 {
		t.Fatalf("second sync wrote %d, reloaded %d", n, reloads)
	}
	got, _ := s.Get(ctx, a.ID)
	got.CertPEM = "RENEWED ELSEWHERE"
	_ = s.Renewed(ctx, got)
	if n := r.Sync(ctx); n != 1 || reloads != 2 {
		t.Fatalf("sync after renewal wrote %d, reloaded %d", n, reloads)
	}
}

func TestNoStoreYetDoesNothing(t *testing.T) {
	r := &Renewer{Store: func() *Store { return nil }, Dir: t.TempDir()}
	if r.Pass(context.Background()) != 0 || r.Sync(context.Background()) != 0 {
		t.Fatal("did work without a store")
	}
}
