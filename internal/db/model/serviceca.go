// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package model

import (
	"time"

	"github.com/gsoultan/storm/v2"
)

// ServiceCA is a row of service_ca, created by migration 76: the private CA
// that lets the gateway and its services verify each other (ADR 0115, phase
// 2). There is one, id "default". KeyPEM is encrypted with the enc: scheme;
// the CA is not created without GATEON_ENCRYPTION_KEY. CRLPEM is the signed
// revocation list every node writes to disk, re-signed before
// CRLNextUpdate.
type ServiceCA struct {
	ID            string
	CertPEM       string
	KeyPEM        string
	CRLPEM        string
	CRLNumber     int64
	CRLNextUpdate *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Schema states the table name, the defaults and that the timestamps carry
// no zone, which is how migration 76 declares them.
func (m *ServiceCA) Schema(t *storm.Table) {
	t.Name("service_ca")
	t.PrimaryKey(&m.ID)
	t.Col(&m.CRLPEM).Named("crl_pem").Default("''")
	t.Col(&m.CRLNumber).Named("crl_number").Default("0")
	t.Col(&m.CRLNextUpdate).Named("crl_next_update").WithoutTimeZone()
	t.Col(&m.CreatedAt).WithoutTimeZone()
	t.Col(&m.UpdatedAt).WithoutTimeZone()
}

// ServiceInstanceCertificate is a row of service_instance_certificates,
// created by migration 76: one server certificate the service CA issued to
// one instance of a service. The key is never stored; it leaves the gateway
// once, in the download. RevokedAt set means the revocation list names it.
type ServiceInstanceCertificate struct {
	// Serial is the certificate's serial number, base 16.
	Serial      string
	ServiceID   string
	Instance    string
	Fingerprint string
	NotAfter    time.Time
	IssuedAt    time.Time
	// IssuedBy is the user who downloaded it, for the audit trail.
	IssuedBy  string
	RevokedAt *time.Time
}

// Schema states the table name, the default, the service index under the
// name migration 76 gave it, and that the timestamps carry no zone.
func (m *ServiceInstanceCertificate) Schema(t *storm.Table) {
	t.Name("service_instance_certificates")
	t.PrimaryKey(&m.Serial)
	t.Col(&m.IssuedBy).Default("''")
	t.Col(&m.NotAfter).WithoutTimeZone()
	t.Col(&m.IssuedAt).WithoutTimeZone()
	t.Col(&m.RevokedAt).WithoutTimeZone()
	t.Index(&m.ServiceID).Named("idx_service_instance_certificates_service")
}
