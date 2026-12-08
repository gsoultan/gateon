// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package db

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/gsoultan/gateon/internal/testutil"
)

// Migration 74 adds security_threats.hits, how many requests a row stands for
// once repeated refusals fold into one (ADR 0114). A row written without it --
// every row before the migration, and every row the release before writes
// after a rollback -- stands for one request.
func TestEveryStoredThreatSaysHowManyRequestsItStandsFor(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		conn, dialect, err := Open("sqlite://" + filepath.Join(t.TempDir(), "m74.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		checkMigration74(t, conn, dialect)
	})
	t.Run("postgres", func(t *testing.T) {
		conn, dialect, err := Open(testutil.PostgresDSN(t, "skipping the Postgres run"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		checkMigration74(t, conn, dialect)
	})
}

func checkMigration74(t *testing.T, conn *sql.DB, dialect Dialect) {
	t.Helper()
	if err := Migrate(conn, dialect); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := migration(t, 74).Up(conn, dialect); err != nil {
		t.Fatalf("migration 74 over an installation that already has it: %v", err)
	}
	const id = "m74-threat"
	del := dialect.Rebind(`DELETE FROM security_threats WHERE id = ?`)
	if _, err := conn.Exec(del, id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = conn.Exec(del, id) })
	// The insert the release before this one makes: no hits column.
	if _, err := conn.Exec(dialect.Rebind(`INSERT INTO security_threats (id, type, source_ip, score, details, action_taken)
		VALUES (?, 'ip_mitigation', '100.64.74.1', 0, '', 'blocked')`), id); err != nil {
		t.Fatalf("insert a threat without hits: %v", err)
	}
	var hits int64
	if err := conn.QueryRow(dialect.Rebind(`SELECT hits FROM security_threats WHERE id = ?`), id).Scan(&hits); err != nil {
		t.Fatalf("read hits: %v", err)
	}
	if hits != 1 {
		t.Fatalf("hits of a threat written without it = %d; want 1", hits)
	}
}
