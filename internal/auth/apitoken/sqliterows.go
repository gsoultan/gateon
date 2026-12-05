// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package apitoken

import (
	"context"
	"time"

	gen "github.com/gsoultan/gateon/internal/db/gen/sqlite/apitoken"
	"github.com/gsoultan/storm/v2/runtime"
)

// sqliteRows reads and writes api_tokens through the code storm generated for
// SQLite. It and its twin differ only in the package they call: each
// dialect's Row is a type of its own, with the same fields as record.
type sqliteRows struct{ ex runtime.Executor }

func (r sqliteRows) count(ctx context.Context) (int64, error) {
	return gen.New().Count(ctx, r.ex)
}

func (r sqliteRows) insert(ctx context.Context, rec *record) error {
	row := gen.Row(*rec)
	return gen.Insert(ctx, r.ex, &row)
}

func (r sqliteRows) page(ctx context.Context, limit, offset int64) ([]record, error) {
	rows, err := gen.New().Order(gen.CreatedAt.Desc(), gen.ID.Asc()).
		Limit(limit).Offset(offset).All(ctx, r.ex, nil)
	if err != nil {
		return nil, err
	}
	out := make([]record, len(rows))
	for i := range rows {
		out[i] = record(rows[i])
	}
	return out, nil
}

func (r sqliteRows) byHash(ctx context.Context, hash string) (record, bool, error) {
	row, ok, err := gen.New().Where(gen.TokenHash.Eq(hash)).One(ctx, r.ex)
	return record(row), ok, err
}

func (r sqliteRows) remove(ctx context.Context, id string) error {
	return gen.Delete(ctx, r.ex, id)
}

func (r sqliteRows) touch(ctx context.Context, id string, at time.Time) error {
	m := gen.MutateKey(id)
	m.SetLastUsedAt(at)
	return m.Update(ctx, r.ex)
}
