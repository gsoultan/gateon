// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package servicetrust

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gsoultan/gateon/internal/db"
	"github.com/gsoultan/gateon/internal/db/dbtest"
	"github.com/gsoultan/gateon/internal/db/stormdb"
	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/tls/serviceca"
)

func openWithCerts(t *testing.T, url string) (*Trust, *managedcert.Store, *sql.DB) {
	t.Helper()
	database, dialect, err := db.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := db.Migrate(database, dialect); err != nil {
		t.Fatal(err)
	}
	st, err := stormdb.Open(context.Background(), url, database, dialect)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return New(st), managedcert.NewStore(st), database
}

// verifyClient checks that certPEM chains to the service CA as a client.
func verifyClient(t *testing.T, caPEM string, c managedcert.Certificate) *x509.Certificate {
	t.Helper()
	pair, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(caPEM))
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("the client certificate does not chain to the service CA: %v", err)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != serviceca.ClientURI {
		t.Fatalf("URIs %v", leaf.URIs)
	}
	return leaf
}

func TestTheGatewayHasOneClientCertificateSignedByTheServiceCA(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	for name, url := range map[string]func(tb testing.TB) string{
		"sqlite":   func(tb testing.TB) string { return filepath.Join(tb.TempDir(), "trust.db") },
		"postgres": dbtest.Postgres,
	} {
		t.Run(name, func(t *testing.T) {
			tr, certs, _ := openWithCerts(t, url(t))
			ctx := context.Background()
			got := make([]managedcert.Certificate, 4)
			var wg sync.WaitGroup
			for i := range got {
				wg.Add(1)
				go func() {
					defer wg.Done()
					c, err := EnsureClient(ctx, tr, certs)
					if err != nil {
						t.Error(err)
					}
					got[i] = c
				}()
			}
			wg.Wait()
			for _, c := range got {
				if c.ID != ClientCertID || c.CertPEM == "" || c.CertPEM != got[0].CertPEM {
					t.Fatal("replicas ensuring the client certificate at once ended with different ones")
				}
			}
			if got[0].Issuer != managedcert.IssuerGateonServiceClient {
				t.Fatalf("issuer %q", got[0].Issuer)
			}
			caPEM, _, _ := tr.CACertificate(ctx)
			verifyClient(t, caPEM, got[0])
			if _, total, _ := certs.List(ctx, 0, 10); total != 1 {
				t.Fatalf("%d managed certificates, want 1", total)
			}
		})
	}
}

func TestTheRenewerRenewsTheClientCertificateFromTheServiceCA(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	tr, certs, _ := openWithCerts(t, filepath.Join(t.TempDir(), "trust.db"))
	ctx := context.Background()
	first, err := EnsureClient(ctx, tr, certs)
	if err != nil {
		t.Fatal(err)
	}
	if want := first.NotAfter.Add(-clientRenewBefore); !first.RenewAfter.Equal(want) {
		t.Fatalf("renew after %v, want %v", first.RenewAfter, want)
	}
	due := first
	due.RenewAfter = time.Now().UTC().Add(-time.Hour)
	if err := certs.Renewed(ctx, due); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r := &managedcert.Renewer{Store: func() *managedcert.Store { return certs }, Dir: dir,
		Issuer: managedcert.ByIssuer{managedcert.IssuerGateonServiceClient: ClientIssuer{Trust: func() *Trust { return tr }}}}
	if n := r.Pass(ctx); n != 1 {
		t.Fatalf("renewed %d, want 1", n)
	}
	got, _ := certs.Get(ctx, ClientCertID)
	if got.CertPEM == first.CertPEM || got.RenewAfter.Before(time.Now()) {
		t.Fatal("the client certificate was not renewed")
	}
	caPEM, _, _ := tr.CACertificate(ctx)
	verifyClient(t, caPEM, got)
	if b, _ := os.ReadFile(filepath.Join(dir, ClientCertID+".crt")); string(b) != got.CertPEM {
		t.Fatal("the renewed certificate was not written for the gateway to present")
	}
}

func TestARenewalNeverCreatesTheCA(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	tr, _, database := openWithCerts(t, filepath.Join(t.TempDir(), "trust.db"))
	_, err := ClientIssuer{Trust: func() *Trust { return tr }}.Issue(context.Background(),
		managedcert.Certificate{ID: ClientCertID})
	if err == nil {
		t.Fatal("a renewal with no CA succeeded")
	}
	var n int
	if err := database.QueryRow(`SELECT count(*) FROM service_ca`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a renewal created a CA: %d %v", n, err)
	}
	if _, err := (ClientIssuer{}).Issue(context.Background(), managedcert.Certificate{}); err == nil {
		t.Fatal("a renewal before setup succeeded")
	}
}

func TestEveryNodeWritesTheCAAndTheCurrentRevocationList(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	tr, _, _ := openWithCerts(t, filepath.Join(t.TempDir(), "trust.db"))
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "service-trust")
	k := &Keeper{Trust: func() *Trust { return tr }, Dir: dir}
	k.Pass(ctx)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("a node wrote files, or created the CA, before there was one")
	}
	caPEM, _, err := tr.CACertificate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	issued, _ := tr.IssueInstance(ctx, "svc-1", "10.0.0.12", "alice")
	k.Pass(ctx)
	files := FilesIn(dir)
	if b, _ := os.ReadFile(files.CAPath); string(b) != caPEM {
		t.Fatal("the CA was not written")
	}
	if _, err := tr.Revoke(ctx, issued.Serial.Text(16)); err != nil {
		t.Fatal(err)
	}
	k.Pass(ctx)
	b, _ := os.ReadFile(files.CRLPath)
	crl := parseCRL(t, string(b))
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(issued.Serial) != 0 {
		t.Fatalf("the written list does not hold the revocation: %+v", crl.RevokedCertificateEntries)
	}

	// A list near its next update is re-signed by the pass, and written.
	later := time.Now().UTC().Add(serviceca.CRLLifetime - resignBefore + time.Hour)
	tr.now = func() time.Time { return later }
	k.Pass(ctx)
	b, _ = os.ReadFile(files.CRLPath)
	if fresh := parseCRL(t, string(b)); fresh.Number.Cmp(crl.Number) <= 0 || len(fresh.RevokedCertificateEntries) != 1 {
		t.Fatalf("the list was not re-signed and written: number %v", fresh.Number)
	}
}
