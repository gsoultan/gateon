// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package servicetrust

import (
	"context"
	"time"

	cagen "github.com/gsoultan/gateon/internal/db/gen/pg/serviceca"
	certgen "github.com/gsoultan/gateon/internal/db/gen/pg/serviceinstancecertificate"
	"github.com/gsoultan/storm/v2/runtime"
)

// pgRows reads and writes the service CA tables through the code storm
// generated for Postgres. It and its twin differ only in the packages they call.
type pgRows struct{ ex runtime.Executor }

func (r pgRows) with(ex runtime.Executor) rows { return pgRows{ex: ex} }

func (r pgRows) executor() runtime.Executor { return r.ex }

func (r pgRows) caGet(ctx context.Context, lock bool) (caRecord, bool, error) {
	q := cagen.New().Where(cagen.ID.Eq(caID))
	if lock {
		q = q.ForUpdate()
	}
	row, ok, err := q.One(ctx, r.ex)
	return caRecord(row), ok, err
}

// caGetID reads the CA row id: the service CA's, or another CA the gateway
// keeps in the same table.
func (r pgRows) caGetID(ctx context.Context, id string) (caRecord, bool, error) {
	row, ok, err := cagen.New().Where(cagen.ID.Eq(id)).One(ctx, r.ex)
	return caRecord(row), ok, err
}

func (r pgRows) caInsert(ctx context.Context, rec *caRecord) error {
	row := cagen.Row(*rec)
	return cagen.Insert(ctx, r.ex, &row)
}

func (r pgRows) caSetCRL(ctx context.Context, pem string, number int64, next, at time.Time) error {
	m := cagen.MutateKey(caID)
	m.SetCrlPem(pem)
	m.SetCrlNumber(number)
	m.SetCrlNextUpdate(next)
	m.SetUpdatedAt(at)
	return m.Update(ctx, r.ex)
}

func (r pgRows) certInsert(ctx context.Context, rec *certRecord) error {
	row := certgen.Row(*rec)
	return certgen.Insert(ctx, r.ex, &row)
}

func (r pgRows) certGet(ctx context.Context, serial string) (certRecord, bool, error) {
	row, ok, err := certgen.New().Where(certgen.Serial.Eq(serial)).One(ctx, r.ex)
	return certRecord(row), ok, err
}

func (r pgRows) certRevoke(ctx context.Context, serial string, at time.Time) error {
	m := certgen.MutateKey(serial)
	m.SetRevokedAt(at)
	return m.Update(ctx, r.ex)
}

func (r pgRows) certCount(ctx context.Context, serviceID string) (int64, error) {
	return certgen.New().Where(certgen.ServiceID.Eq(serviceID)).Count(ctx, r.ex)
}

func (r pgRows) certPage(ctx context.Context, serviceID string, limit, offset int64) ([]certRecord, error) {
	rows, err := certgen.New().Where(certgen.ServiceID.Eq(serviceID)).
		Order(certgen.IssuedAt.Desc(), certgen.Serial.Asc()).Limit(limit).Offset(offset).All(ctx, r.ex, nil)
	return pgCertRecords(rows), err
}

// revoked returns at most limit revoked certificates that have not expired:
// an expired certificate is refused anyway, so the list need not carry it.
func (r pgRows) revoked(ctx context.Context, at time.Time, limit int64) ([]certRecord, error) {
	rows, err := certgen.New().Where(certgen.RevokedAt.IsNotNull(), certgen.NotAfter.Gt(at)).
		Order(certgen.Serial.Asc()).Limit(limit).All(ctx, r.ex, nil)
	return pgCertRecords(rows), err
}

func pgCertRecords(rows []certgen.Row) []certRecord {
	out := make([]certRecord, len(rows))
	for i := range rows {
		out[i] = certRecord(rows[i])
	}
	return out
}
