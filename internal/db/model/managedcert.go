// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package model

import (
	"time"

	"github.com/gsoultan/storm/v2"
)

// ManagedCertificate is a row of managed_certificates, created by migration
// 75: a certificate the gateway obtained itself and renews (ADR 0115). The
// database is the source of truth so replicas share one certificate; KeyPEM
// is encrypted with the enc: scheme when GATEON_ENCRYPTION_KEY is set.
type ManagedCertificate struct {
	ID string
	// Hosts is the certificate's names, comma-separated, sorted.
	Hosts string
	// Issuer is "cloudflare_origin_ca" or "acme_dns01".
	Issuer string
	// KeyType is "ecdsa-p256" or "rsa-2048".
	KeyType string
	// ZoneID and ProviderCertID name the zone and the certificate at the
	// issuer, so a replaced certificate can be revoked there.
	ZoneID         string
	ProviderCertID string
	CertPEM        string
	KeyPEM         string
	NotAfter       time.Time
	RenewAfter     time.Time
	LastAttemptAt  *time.Time
	LastError      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// Schema states the table name, the defaults and that the timestamps carry
// no zone, which is how migration 75 declares them.
func (m *ManagedCertificate) Schema(t *storm.Table) {
	t.Name("managed_certificates")
	t.PrimaryKey(&m.ID)
	t.Col(&m.KeyType).Default("'ecdsa-p256'")
	t.Col(&m.ZoneID).Default("''")
	t.Col(&m.ProviderCertID).Default("''")
	t.Col(&m.LastError).Default("''")
	t.Col(&m.NotAfter).WithoutTimeZone()
	t.Col(&m.RenewAfter).WithoutTimeZone()
	t.Col(&m.LastAttemptAt).WithoutTimeZone()
	t.Col(&m.CreatedAt).WithoutTimeZone()
	t.Col(&m.UpdatedAt).WithoutTimeZone()
	t.Index(&m.RenewAfter).Named("idx_managed_certificates_renew_after")
}
