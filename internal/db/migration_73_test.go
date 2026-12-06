// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package db

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/gsoultan/storm/v2/runtime/sqlitedrv"
)

// Migration 73: api_tokens on SQLite holds every instant in storm's form, so
// a token made before the upgrade and one made after it list in time order.
// Before it, the earlier release's "2026-12-05 13:00:00 +0000 UTC" sorted
// below storm's "2026-12-05T09:00:00.000000000Z" on the same day, and a list
// newest-first put the 09:00 token above the 13:00 one.
func TestAPITokenTimesSortAcrossTheUpgrade(t *testing.T) {
	conn, dialect, err := Open("sqlite://" + filepath.Join(t.TempDir(), "m73.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := migrateUpTo(conn, dialect, 72); err != nil {
		t.Fatal(err)
	}
	// As the release before storm wrote it: time.Time through database/sql.
	before := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
	used := before.Add(time.Hour)
	if _, err := conn.Exec(`INSERT INTO api_tokens (id, name, token_hash, created_at, last_used_at, expires_at)
		VALUES ('old', 'old', 'h-old', ?, ?, NULL)`, before, used); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(conn, dialect); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// As storm writes one after it, earlier in the same day.
	after := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	if _, err := conn.Exec(`INSERT INTO api_tokens (id, name, token_hash, created_at)
		VALUES ('new', 'new', 'h-new', ?)`, after.Format(sqlitedrv.TimestampFormat)); err != nil {
		t.Fatal(err)
	}
	if got := firstNewest(t, conn); got != "old" {
		t.Errorf("newest first is %q; the 13:00 token is newer than the 09:00 one", got)
	}
	checkOldToken(t, conn, before, used)
	if err := migration(t, 73).Up(conn, dialect); err != nil {
		t.Fatalf("migration 73 over rows already in storm's form: %v", err)
	}
	checkOldToken(t, conn, before, used)
}

func firstNewest(t *testing.T, conn *sql.DB) string {
	t.Helper()
	var id string
	if err := conn.QueryRow(`SELECT id FROM api_tokens ORDER BY created_at DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// checkOldToken: the rewritten row holds the same instants, in storm's form,
// and a NULL stays NULL.
func checkOldToken(t *testing.T, conn *sql.DB, created, used time.Time) {
	t.Helper()
	var c, u string
	var e sql.NullString
	if err := conn.QueryRow(`SELECT CAST(created_at AS TEXT), CAST(last_used_at AS TEXT), expires_at
		FROM api_tokens WHERE id = 'old'`).Scan(&c, &u, &e); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		got  string
		want time.Time
	}{{c, created}, {u, used}} {
		if v.got != v.want.Format(sqlitedrv.TimestampFormat) {
			t.Errorf("stored %q; want %v in storm's form", v.got, v.want)
		}
	}
	if e.Valid {
		t.Errorf("a NULL expiry became %q", e.String)
	}
}

// The migration's frozen copy of storm's format is storm's format.
func TestStormSQLiteTimeIsStormsFormat(t *testing.T) {
	if stormSQLiteTime != sqlitedrv.TimestampFormat {
		t.Fatalf("stormSQLiteTime = %q; storm writes %q", stormSQLiteTime, sqlitedrv.TimestampFormat)
	}
}
