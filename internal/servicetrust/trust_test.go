// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package servicetrust

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsoultan/gateon/internal/db"
	"github.com/gsoultan/gateon/internal/db/dbtest"
	"github.com/gsoultan/gateon/internal/db/stormdb"
	"github.com/gsoultan/gateon/internal/tls/serviceca"
)

func TestMain(m *testing.M) { os.Exit(dbtest.Run(m)) }

const testKey = "0123456789abcdef0123456789abcdef"

func onEachEngine(t *testing.T, test func(t *testing.T, tr *Trust, database *sql.DB)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		tr, database := open(t, filepath.Join(t.TempDir(), "trust.db"))
		test(t, tr, database)
	})
	t.Run("postgres", func(t *testing.T) {
		tr, database := open(t, dbtest.Postgres(t))
		test(t, tr, database)
	})
}

func open(t *testing.T, url string) (*Trust, *sql.DB) {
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
	return New(st), database
}

func parseCRL(t *testing.T, crlPEM string) *x509.RevocationList {
	t.Helper()
	block, _ := pem.Decode([]byte(crlPEM))
	if block == nil {
		t.Fatal("no revocation list")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

// A trust anchor's key is never stored in the clear: with no encryption key
// the CA is not created at all, rather than created readable.
func TestTheCAIsNotCreatedWithoutAnEncryptionKey(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", "")
	onEachEngine(t, func(t *testing.T, tr *Trust, database *sql.DB) {
		if _, _, err := tr.CACertificate(context.Background()); !errors.Is(err, ErrNoEncryptionKey) {
			t.Fatalf("err %v", err)
		}
		var n int
		if err := database.QueryRow(`SELECT count(*) FROM service_ca`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("rows %d %v", n, err)
		}
	})
}

func TestTheCAKeyIsStoredEncryptedAndTheCAIsCreatedOnce(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	onEachEngine(t, func(t *testing.T, tr *Trust, database *sql.DB) {
		ctx := context.Background()
		var wg sync.WaitGroup
		certs := make([]string, 4)
		for i := range certs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				certs[i], _, _ = tr.CACertificate(ctx)
			}()
		}
		wg.Wait()
		for _, c := range certs {
			if c == "" || c != certs[0] {
				t.Fatal("replicas creating the CA at once ended with different CAs")
			}
		}
		var key string
		if err := database.QueryRow(`SELECT key_pem FROM service_ca`).Scan(&key); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(key, "enc:") || strings.Contains(key, "PRIVATE KEY") {
			t.Fatalf("the CA key is stored as %.20q", key)
		}
	})
}

func TestAnIssuedInstanceIsRecordedWithoutItsKeyAndCanBeRevoked(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	onEachEngine(t, func(t *testing.T, tr *Trust, database *sql.DB) {
		ctx := context.Background()
		issued, err := tr.IssueInstance(ctx, "svc-1", "10.0.0.12:8080", "alice")
		if err != nil {
			t.Fatal(err)
		}
		other, _ := tr.IssueInstance(ctx, "svc-1", "10.0.0.13:8080", "alice")
		list, total, err := tr.List(ctx, "svc-1", 0, 10)
		if err != nil || total != 2 || len(list) != 2 {
			t.Fatalf("list %v total %d err %v", list, total, err)
		}
		var cols string
		rs, err := database.Query(`SELECT serial, instance, fingerprint, issued_by FROM service_instance_certificates`)
		if err != nil {
			t.Fatal(err)
		}
		for rs.Next() {
			var a, b, c, d string
			_ = rs.Scan(&a, &b, &c, &d)
			if a == issued.Serial.Text(16) {
				cols = a + b + c + d
			}
		}
		_ = rs.Close()
		if strings.Contains(cols, "PRIVATE") || !strings.Contains(cols, "10.0.0.12") || !strings.Contains(cols, "alice") {
			t.Fatalf("row %q", cols)
		}

		got, err := tr.Revoke(ctx, issued.Serial.Text(16))
		if err != nil || got.RevokedAt.IsZero() {
			t.Fatalf("revoke %+v %v", got, err)
		}
		caPEM, crlPEM, _ := tr.CACertificate(ctx)
		crl := parseCRL(t, crlPEM)
		ca, _ := serviceca.ParseCert(caPEM)
		if err := crl.CheckSignatureFrom(ca); err != nil {
			t.Fatal(err)
		}
		if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(issued.Serial) != 0 {
			t.Fatalf("list %+v", crl.RevokedCertificateEntries)
		}
		if crl.Number.Int64() != 2 {
			t.Fatalf("list number %v", crl.Number)
		}
		_ = other
		if _, err := tr.Revoke(ctx, "abc"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown serial: %v", err)
		}
	})
}

func TestTheListIsResignedBeforeItGoesStale(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	onEachEngine(t, func(t *testing.T, tr *Trust, _ *sql.DB) {
		ctx := context.Background()
		start := time.Now().UTC()
		tr.now = func() time.Time { return start }
		if _, _, err := tr.CACertificate(ctx); err != nil {
			t.Fatal(err)
		}
		if done, err := tr.ResignIfDue(ctx); err != nil || done {
			t.Fatalf("a fresh list was re-signed: %v %v", done, err)
		}
		tr.now = func() time.Time { return start.Add(serviceca.CRLLifetime - resignBefore + time.Minute) }
		if done, err := tr.ResignIfDue(ctx); err != nil || !done {
			t.Fatalf("a list near its next update was not re-signed: %v %v", done, err)
		}
		_, crlPEM, _ := tr.CACertificate(ctx)
		if crl := parseCRL(t, crlPEM); !crl.NextUpdate.After(start.Add(serviceca.CRLLifetime)) {
			t.Fatalf("next update %v", crl.NextUpdate)
		}
	})
}

func TestAServiceIsIssuedABoundedNumberOfCertificates(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	tr, _ := open(t, filepath.Join(t.TempDir(), "trust.db"))
	ctx := context.Background()
	for i := 0; i < MaxPerService; i++ {
		if _, err := tr.IssueInstance(ctx, "svc", "10.0.0.1", "u"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.IssueInstance(ctx, "svc", "10.0.0.1", "u"); !errors.Is(err, ErrTooMany) {
		t.Fatalf("past the bound: %v", err)
	}
}

// Two replicas revoking at once: whichever signs last must list both.
func TestConcurrentRevocationsAreBothListed(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	onEachEngine(t, func(t *testing.T, tr *Trust, _ *sql.DB) {
		ctx := context.Background()
		var serials []string
		for i := 0; i < 4; i++ {
			got, err := tr.IssueInstance(ctx, "svc", "10.0.0.12", "u")
			if err != nil {
				t.Fatal(err)
			}
			serials = append(serials, got.Serial.Text(16))
		}
		var wg sync.WaitGroup
		for _, s := range serials {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 200 { // SQLite may answer a busy writer with an error; retry it
					if _, err := tr.Revoke(ctx, s); err == nil {
						return
					}
				}
				t.Errorf("revoke %s never succeeded", s)
			}()
		}
		wg.Wait()
		_, crlPEM, _ := tr.CACertificate(ctx)
		if n := len(parseCRL(t, crlPEM).RevokedCertificateEntries); n != len(serials) {
			t.Fatalf("the list names %d of %d revoked certificates", n, len(serials))
		}
	})
}
