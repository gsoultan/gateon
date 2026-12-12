// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/gsoultan/gateon/internal/db"
	"github.com/gsoultan/gateon/internal/db/stormdb"
	"github.com/gsoultan/gateon/internal/managedcert"
)

func openCertStore(t *testing.T) *managedcert.Store {
	t.Helper()
	url := filepath.Join(t.TempDir(), "certs.db")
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
	return managedcert.NewStore(storm)
}
