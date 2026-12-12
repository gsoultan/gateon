// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsoultan/gateon/internal/db"
	"github.com/gsoultan/gateon/internal/db/dbtest"
	"github.com/gsoultan/gateon/internal/db/stormdb"
)

func TestMain(m *testing.M) { os.Exit(dbtest.Run(m)) }

// onEachEngine runs test over a fresh, migrated SQLite database and again over
// Postgres, which skips when GATEON_TEST_POSTGRES_DSN is unset (ADR 0111).
func onEachEngine(t *testing.T, test func(t *testing.T, s *Store, database *sql.DB)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		s, database := openStore(t, filepath.Join(t.TempDir(), "certs.db"))
		test(t, s, database)
	})
	t.Run("postgres", func(t *testing.T) {
		s, database := openStore(t, dbtest.Postgres(t))
		test(t, s, database)
	})
}

func openStore(t *testing.T, url string) (*Store, *sql.DB) {
	t.Helper()
	database, dialect, err := db.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := db.Migrate(database, dialect); err != nil {
		t.Fatal(err)
	}
	storm, err := stormdb.Open(context.Background(), url, database, dialect)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(storm.Close)
	return NewStore(storm), database
}

var day = 24 * time.Hour

func sample(renewIn time.Duration) Certificate {
	now := time.Now().UTC().Truncate(time.Second)
	return Certificate{Hosts: []string{"b.example.com", "a.example.com"}, Issuer: IssuerCloudflareOriginCA,
		KeyType: "ecdsa-p256", ZoneID: "z1", ProviderCertID: "cf1",
		CertPEM: "CERT", KeyPEM: "-----BEGIN EC PRIVATE KEY-----\nsecret\n",
		NotAfter: now.Add(365 * day), RenewAfter: now.Add(renewIn)}
}

func TestAddGetRoundTrip(t *testing.T) {
	onEachEngine(t, func(t *testing.T, s *Store, _ *sql.DB) {
		ctx := context.Background()
		c, err := s.Add(ctx, sample(335*day))
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(got.Hosts, ",") != "a.example.com,b.example.com" || got.KeyPEM != c.KeyPEM ||
			got.Issuer != IssuerCloudflareOriginCA || !got.NotAfter.Equal(c.NotAfter) || got.ProviderCertID != "cf1" {
			t.Fatalf("got %+v", got)
		}
	})
}

// TestKeyIsEncryptedAtRest: with GATEON_ENCRYPTION_KEY set, the table holds
// ciphertext, and List never hands the key out.
func TestKeyIsEncryptedAtRest(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef")
	onEachEngine(t, func(t *testing.T, s *Store, database *sql.DB) {
		ctx := context.Background()
		c, err := s.Add(ctx, sample(335*day))
		if err != nil {
			t.Fatal(err)
		}
		var stored string
		if err := database.QueryRow(`SELECT key_pem FROM managed_certificates WHERE id = '` + c.ID + `'`).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(stored, "enc:") || strings.Contains(stored, "secret") {
			t.Fatalf("key stored as %q", stored)
		}
		list, total, err := s.List(ctx, 0, 10)
		if err != nil || total != 1 || len(list) != 1 || list[0].KeyPEM != "" {
			t.Fatalf("List = %+v, %d, %v", list, total, err)
		}
	})
}

func TestDueIsSoonestFirstAndBounded(t *testing.T) {
	onEachEngine(t, func(t *testing.T, s *Store, _ *sql.DB) {
		ctx := context.Background()
		late, _ := s.Add(ctx, sample(-1*time.Hour))
		early, _ := s.Add(ctx, sample(-48*time.Hour))
		_, _ = s.Add(ctx, sample(30*day))
		due, err := s.Due(ctx, time.Now(), 10)
		if err != nil || len(due) != 2 || due[0].ID != early.ID || due[1].ID != late.ID || due[0].KeyPEM == "" {
			t.Fatalf("Due = %+v, %v", due, err)
		}
		if one, _ := s.Due(ctx, time.Now(), 1); len(one) != 1 {
			t.Fatalf("limit not applied: %d", len(one))
		}
	})
}

func TestFailedThenRenewed(t *testing.T) {
	onEachEngine(t, func(t *testing.T, s *Store, _ *sql.DB) {
		ctx := context.Background()
		c, _ := s.Add(ctx, sample(-time.Hour))
		if err := s.Failed(ctx, c.ID, "Cloudflare: rate limited"); err != nil {
			t.Fatal(err)
		}
		got, _ := s.Get(ctx, c.ID)
		if got.LastError == "" || got.LastAttemptAt.IsZero() || got.CertPEM != "CERT" {
			t.Fatalf("after failure: %+v", got)
		}
		got.CertPEM, got.RenewAfter = "CERT2", time.Now().UTC().Add(335*day)
		if err := s.Renewed(ctx, got); err != nil {
			t.Fatal(err)
		}
		again, _ := s.Get(ctx, c.ID)
		if again.CertPEM != "CERT2" || again.LastError != "" || again.KeyPEM != c.KeyPEM {
			t.Fatalf("after renewal: %+v", again)
		}
		if due, _ := s.Due(ctx, time.Now(), 10); len(due) != 0 {
			t.Fatalf("renewed certificate still due: %v", due)
		}
	})
}

func TestDeleteAndNotFound(t *testing.T) {
	onEachEngine(t, func(t *testing.T, s *Store, _ *sql.DB) {
		ctx := context.Background()
		c, _ := s.Add(ctx, sample(day))
		if err := s.Delete(ctx, c.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get(ctx, c.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get after delete: %v", err)
		}
		if err := s.Delete(ctx, c.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second delete: %v", err)
		}
	})
}

func TestAddRefusesIncomplete(t *testing.T) {
	onEachEngine(t, func(t *testing.T, s *Store, _ *sql.DB) {
		c := sample(day)
		c.KeyPEM = ""
		if _, err := s.Add(context.Background(), c); err == nil {
			t.Fatal("stored a certificate with no key")
		}
	})
}
