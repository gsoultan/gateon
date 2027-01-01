// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package servicetrust keeps the private service CA and the certificates it
// issued to service instances in the management database, so that every
// replica shares one CA (ADR 0115, phase 2). The cryptography is package
// serviceca; this package decides what is stored, encrypted, listed and
// revoked.
package servicetrust

import (
	"context"
	"errors"
	"time"

	"github.com/gsoultan/gateon/internal/db/stormdb"
	"github.com/gsoultan/storm/v2/runtime"
)

// caID is the one service CA's row.
const caID = "default"

// caRecord is a row of service_ca: the fields of each generated Row, in the
// same order and of the same types.
type caRecord struct {
	ID            string
	CertPem       string
	KeyPem        string
	CrlPem        string
	CrlNumber     int64
	CrlNextUpdate runtime.Null[time.Time]
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// certRecord is a row of service_instance_certificates.
type certRecord struct {
	Serial      string
	ServiceID   string
	Instance    string
	Fingerprint string
	NotAfter    time.Time
	IssuedAt    time.Time
	IssuedBy    string
	RevokedAt   runtime.Null[time.Time]
}

// rows is the two tables, through the code storm generated for one dialect.
type rows interface {
	with(ex runtime.Executor) rows
	executor() runtime.Executor
	caGet(ctx context.Context, lock bool) (caRecord, bool, error)
	caGetID(ctx context.Context, id string) (caRecord, bool, error)
	caInsert(ctx context.Context, rec *caRecord) error
	caSetCRL(ctx context.Context, pem string, number int64, next, at time.Time) error
	certInsert(ctx context.Context, rec *certRecord) error
	certGet(ctx context.Context, serial string) (certRecord, bool, error)
	certRevoke(ctx context.Context, serial string, at time.Time) error
	certCount(ctx context.Context, serviceID string) (int64, error)
	certPage(ctx context.Context, serviceID string, limit, offset int64) ([]certRecord, error)
	revoked(ctx context.Context, at time.Time, limit int64) ([]certRecord, error)
}

func newRows(database *stormdb.DB) rows {
	if database.Postgres {
		return pgRows{ex: database.Executor}
	}
	return sqliteRows{ex: database.Executor}
}

// inTx runs fn in one transaction when the executor can start one. Both
// drivers' pools can; an executor that cannot is a wiring error, refused
// rather than run without the guarantee the caller asked for.
func inTx(ctx context.Context, r rows, fn func(r rows) error) error {
	db, ok := r.executor().(runtime.DB)
	if !ok {
		return errors.New("service CA: the database cannot start a transaction")
	}
	return runtime.InTx(ctx, db, func(ex runtime.Executor) error { return fn(r.with(ex)) })
}
