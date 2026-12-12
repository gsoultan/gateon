// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"time"

	gen "github.com/gsoultan/gateon/internal/db/gen/sqlite/managedcertificate"
	"github.com/gsoultan/storm/v2/runtime"
)

// sqliteRows reads and writes managed_certificates through the code storm generated
// for SQLite. It and its twin differ only in the package they call.
type sqliteRows struct{ ex runtime.Executor }

func (r sqliteRows) count(ctx context.Context) (int64, error) {
	return gen.New().Count(ctx, r.ex)
}

func (r sqliteRows) insert(ctx context.Context, rec *record) error {
	row := gen.Row(*rec)
	return gen.Insert(ctx, r.ex, &row)
}

// replace writes what a renewal changes, and nothing it did not.
func (r sqliteRows) replace(ctx context.Context, rec *record) error {
	m := gen.MutateKey(rec.ID)
	m.SetHosts(rec.Hosts)
	m.SetKeyType(rec.KeyType)
	m.SetProviderCertID(rec.ProviderCertID)
	m.SetCertPem(rec.CertPem)
	m.SetKeyPem(rec.KeyPem)
	m.SetNotAfter(rec.NotAfter)
	m.SetRenewAfter(rec.RenewAfter)
	m.SetLastError(rec.LastError)
	m.SetUpdatedAt(rec.UpdatedAt)
	return m.Update(ctx, r.ex)
}

func (r sqliteRows) byID(ctx context.Context, id string) (record, bool, error) {
	row, ok, err := gen.New().Where(gen.ID.Eq(id)).One(ctx, r.ex)
	return record(row), ok, err
}

func (r sqliteRows) page(ctx context.Context, limit, offset int64) ([]record, error) {
	rows, err := gen.New().Order(gen.RenewAfter.Asc(), gen.ID.Asc()).
		Limit(limit).Offset(offset).All(ctx, r.ex, nil)
	return sqliteRecords(rows), err
}

func (r sqliteRows) due(ctx context.Context, at time.Time, limit int64) ([]record, error) {
	rows, err := gen.New().Where(gen.RenewAfter.Lte(at)).
		Order(gen.RenewAfter.Asc(), gen.ID.Asc()).Limit(limit).All(ctx, r.ex, nil)
	return sqliteRecords(rows), err
}

func (r sqliteRows) failed(ctx context.Context, id string, at time.Time, msg string) error {
	m := gen.MutateKey(id)
	m.SetLastAttemptAt(at)
	m.SetLastError(msg)
	return m.Update(ctx, r.ex)
}

func (r sqliteRows) remove(ctx context.Context, id string) error {
	return gen.Delete(ctx, r.ex, id)
}

func sqliteRecords(rows []gen.Row) []record {
	out := make([]record, len(rows))
	for i := range rows {
		out[i] = record(rows[i])
	}
	return out
}
