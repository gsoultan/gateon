// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package model_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/gsoultan/gateon/internal/db"
	"github.com/gsoultan/gateon/internal/db/dbtest"
	"github.com/gsoultan/gateon/internal/db/model"
	"github.com/gsoultan/storm/v2"
	"github.com/gsoultan/storm/v2/migrate"
	"github.com/gsoultan/storm/v2/runtime/caduceusdrv"
	"github.com/gsoultan/storm/v2/runtime/sqlitedrv"
	"github.com/gsoultan/storm/v2/schema"
)

func TestMain(m *testing.M) { os.Exit(dbtest.Run(m)) }

// models is every table on storm. A model added to the package and not here
// is not checked, so add it here in the same change.
func models() []any {
	return []any{&model.APIToken{}, &model.ManagedCertificate{}, &model.ServiceCA{}, &model.ServiceInstanceCertificate{}}
}

func build(t *testing.T) *schema.Schema {
	t.Helper()
	s, err := storm.Build(models()...)
	if err != nil {
		t.Fatalf("the models do not build: %v", err)
	}
	return s
}

// The migrations in internal/db own the schema; the models describe it to
// storm, which generates every query from them (ADR 0111). If the two
// disagree, the generated code reads and writes a table that is not there:
// a column the migrations never added, a type they declared otherwise. So the
// tables the models declare must be what migrating an empty database builds,
// on each engine, to the last column, type, default, key and constraint.
// Tables no model declares yet are left out of the comparison.
func TestTheModelsAreWhatTheMigrationsBuild(t *testing.T) {
	want := build(t)
	opts := migrate.Options{DeclaredOnly: true}
	t.Run("sqlite", func(t *testing.T) {
		url := dbtest.SQLite(t, filepath.Join(t.TempDir(), "model.db"))
		database, _, err := db.Open(url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = database.Close() })
		plan, err := migrate.ForSQLite(context.Background(), sqlitedrv.NewPool(database), want, opts)
		if err != nil {
			t.Fatal(err)
		}
		requireEmpty(t, plan)
	})
	t.Run("postgres", func(t *testing.T) {
		url := dbtest.Postgres(t)
		ctx := context.Background()
		conn, err := caduceusdrv.Connect(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(ctx) })
		plan, err := migrate.ForWith(ctx, conn, "public", want, opts)
		if err != nil {
			t.Fatal(err)
		}
		requireEmpty(t, plan)
	})
}

func requireEmpty(t *testing.T, plan migrate.Plan) {
	t.Helper()
	if !plan.Empty() {
		t.Fatalf("the models and the migrated schema differ; storm would change:\n%s\n"+
			"Fix the model, or add a migration, so both say the same thing.", plan.SQL())
	}
}
