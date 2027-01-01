// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"golang.org/x/crypto/acme/autocert"
)

// The DNS-01 issuer uses the account autocert uses: the same cached key, so
// the gateway registers one account with its CA, not one per issuer.
func TestTheACMEAccountIsTheOneAutocertKeeps(t *testing.T) {
	ctx := context.Background()
	cache := autocert.DirCache(t.TempDir())
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	if err := cache.Put(ctx, "acme_account+key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})); err != nil {
		t.Fatal(err)
	}
	m := NewManager(Config{Cache: cache, Email: "ops@example.com", Acme: AcmeConfig{CAServer: "https://ca.test/dir"}})
	c, email, err := m.ACMEClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(c.Key.Public()) || email != "ops@example.com" || c.DirectoryURL != "https://ca.test/dir" {
		t.Fatalf("client key matches: %t, email %q, directory %q", key.PublicKey.Equal(c.Key.Public()), email, c.DirectoryURL)
	}
}

// With no account yet, the key is created once and cached for autocert to
// find, so the next caller, either issuer, gets the same account.
func TestTheACMEAccountIsCreatedOnceAndCached(t *testing.T) {
	ctx := context.Background()
	cache := autocert.DirCache(t.TempDir())
	m := NewManager(Config{Cache: cache})
	first, _, err := m.ACMEClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := m.ACMEClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := first.Key.Public().(*ecdsa.PublicKey)
	if !ok || !pub.Equal(second.Key.Public()) {
		t.Fatal("a second call made a second account key")
	}
	if _, err := cache.Get(ctx, "acme_account+key"); err != nil {
		t.Fatalf("the key is not where autocert reads it: %v", err)
	}
	if first.DirectoryURL != autocert.DefaultACMEDirectory {
		t.Fatalf("directory %q, want Let's Encrypt's", first.DirectoryURL)
	}
}
