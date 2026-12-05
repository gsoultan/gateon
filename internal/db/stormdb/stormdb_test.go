// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package stormdb

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gsoultan/gateon/internal/db"
)

// caduceus sends any setting it does not know to the server as a startup
// parameter, and the server refuses the connection for binary_parameters. So
// lib/pq's settings come out and everything else stays.
func TestThePostgresURLLosesOnlyLibpqSettings(t *testing.T) {
	got, err := postgresDSN("postgres://u:p@h:5432/d?sslmode=require&binary_parameters=yes&TimeZone=Asia/Jakarta&application_name=gw")
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"binary_parameters", "TimeZone", "Asia"} {
		if strings.Contains(got, gone) {
			t.Errorf("%q still carries %s", got, gone)
		}
	}
	for _, kept := range []string{"sslmode=require", "application_name=gw", "u:p@h:5432/d"} {
		if !strings.Contains(got, kept) {
			t.Errorf("%q lost %s", got, kept)
		}
	}
}

// A URL that does not parse is refused without echoing it: it holds the
// password.
func TestABadPostgresURLIsNotEchoed(t *testing.T) {
	_, err := Open(context.Background(), "postgres://u:s3cret@h:bad port/d", nil, db.Dialect{Driver: db.DriverPostgres})
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("err = %v; want a refusal that does not name the password", err)
	}
}

func TestAnUnknownDriverIsRefused(t *testing.T) {
	if _, err := Open(context.Background(), "", nil, db.Dialect{Driver: "mysql"}); !errors.Is(err, ErrUnsupportedDialect) {
		t.Fatalf("err = %v; want ErrUnsupportedDialect", err)
	}
}
