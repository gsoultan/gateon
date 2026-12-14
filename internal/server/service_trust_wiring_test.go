// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/servicetrust"
)

// The gateway's own wiring of the service CA: before first-run setup there is
// no CA to keep or sign with, and once setup runs the keeper writes this
// node's copy of the CA and the renewer signs the gateway's client
// certificate with that same CA, not with Cloudflare's.
func TestTheServiceCAIsWiredToTheKeeperAndTheRenewerOnceSetupRuns(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef")
	t.Setenv("GATEON_DATA_DIR", t.TempDir())
	ctx := context.Background()
	holder := auth.NewHolder(nil)
	s := &Server{AuthManager: holder}
	keeper := newServiceTrustKeeper(s)
	renewer := newCertRenewer(ctx, s)
	want := managedcert.Certificate{ID: servicetrust.ClientCertID, Issuer: managedcert.IssuerGateonServiceClient}

	if serviceTrust(s) != nil {
		t.Fatal("a service CA exists before first-run setup")
	}
	keeper.Pass(ctx)
	if _, err := os.Stat(keeper.Dir); !os.IsNotExist(err) {
		t.Fatalf("the keeper wrote %s before setup (stat: %v)", keeper.Dir, err)
	}
	if _, err := renewer.Issuer.Issue(ctx, want); err == nil {
		t.Fatal("the renewer signed a client certificate before setup")
	}

	mgr, err := auth.NewManager(filepath.Join(t.TempDir(), "auth.db"), "12345678901234567890123456789012", logger.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	holder.Set(mgr)
	if serviceTrust(s) != mgr.ServiceTrust() {
		t.Fatal("the server does not read the service CA set up by auth")
	}
	caPEM, _, err := mgr.ServiceTrust().CACertificate(ctx)
	if err != nil {
		t.Fatal(err)
	}

	keeper.Pass(ctx)
	written, err := os.ReadFile(filepath.Join(keeper.Dir, "ca.crt"))
	if err != nil {
		t.Fatalf("the keeper did not write the CA: %v", err)
	}
	if string(written) != caPEM {
		t.Fatal("the keeper wrote a CA other than the gateway's")
	}

	got, err := renewer.Issuer.Issue(ctx, want)
	if err != nil {
		t.Fatalf("the renewer could not sign the client certificate: %v", err)
	}
	if err := parsePEM(t, got.CertPEM).CheckSignatureFrom(parsePEM(t, caPEM)); err != nil {
		t.Fatalf("the client certificate is not signed by the service CA: %v", err)
	}
}

func parsePEM(t *testing.T, s string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		t.Fatal("not PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
