// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"database/sql"
	"sync"
	"testing"
)

func TestEachCertificateIsRenewedByItsOwnIssuer(t *testing.T) {
	origin, client := &fakeObtainer{}, &fakeObtainer{}
	b := ByIssuer{IssuerCloudflareOriginCA: origin, IssuerGateonServiceClient: client}
	ctx := context.Background()
	if _, err := b.Issue(ctx, Certificate{Issuer: IssuerGateonServiceClient}); err != nil {
		t.Fatal(err)
	}
	if client.issued != 1 || origin.issued != 0 {
		t.Fatalf("origin %d client %d", origin.issued, client.issued)
	}
	if _, err := b.Issue(ctx, Certificate{Issuer: IssuerACMEDNS01}); err == nil {
		t.Fatal("a certificate with no issuer of its own was renewed by another")
	}
	if err := b.Revoke(ctx, Certificate{Issuer: IssuerCloudflareOriginCA, ProviderCertID: "cf1"}); err != nil ||
		len(origin.revoked) != 1 || len(client.revoked) != 0 {
		t.Fatalf("revoked origin %v client %v %v", origin.revoked, client.revoked, err)
	}
}

func TestAddOnceKeepsOneCertificateUnderAFixedID(t *testing.T) {
	onEachEngine(t, func(t *testing.T, s *Store, _ *sql.DB) {
		ctx := context.Background()
		got := make([]Certificate, 4)
		var wg sync.WaitGroup
		for i := range got {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := sample(day)
				c.ID, c.CertPEM = "fixed", "CERT-"+string(rune('a'+i))
				var err error
				if got[i], err = s.AddOnce(ctx, c); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		for _, c := range got {
			if c.ID != "fixed" || c.CertPEM != got[0].CertPEM {
				t.Fatalf("replicas adding at once ended with different certificates: %q vs %q", c.CertPEM, got[0].CertPEM)
			}
		}
		if _, total, _ := s.List(ctx, 0, 10); total != 1 {
			t.Fatalf("%d stored", total)
		}
		if _, err := s.AddOnce(ctx, sample(day)); err == nil {
			t.Fatal("AddOnce without an id succeeded")
		}
	})
}
