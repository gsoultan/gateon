// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package db

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"
)

func init() {
	Register(1, "create_users_table", func(db *sql.DB, dialect Dialect) error {
		query := `CREATE TABLE IF NOT EXISTS users (
			id VARCHAR(255) PRIMARY KEY,
			username VARCHAR(255) UNIQUE NOT NULL,
			password TEXT NOT NULL,
			role VARCHAR(50) NOT NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		);`
		_, err := db.Exec(query)
		return err
	})

	Register(2, "create_path_stats_table", func(db *sql.DB, dialect Dialect) error {
		var query string
		if dialect.Driver == DriverSQLite {
			query = `CREATE TABLE IF NOT EXISTS path_stats (
				day TEXT NOT NULL,
				host TEXT NOT NULL,
				path TEXT NOT NULL,
				req_count INTEGER NOT NULL DEFAULT 0,
				latency_sum_s REAL NOT NULL DEFAULT 0,
				bytes_total INTEGER NOT NULL DEFAULT 0,
				updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY(day, host, path)
			);`
		} else {
			query = `CREATE TABLE IF NOT EXISTS path_stats (
				day VARCHAR(10) NOT NULL,
				host TEXT NOT NULL,
				path TEXT NOT NULL,
				req_count BIGINT NOT NULL DEFAULT 0,
				latency_sum_s DOUBLE PRECISION NOT NULL DEFAULT 0,
				bytes_total BIGINT NOT NULL DEFAULT 0,
				updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY(day, host, path)
			);`
		}
		_, err := db.Exec(query)
		return err
	})

	Register(3, "create_traces_table", func(db *sql.DB, dialect Dialect) error {
		query := `CREATE TABLE IF NOT EXISTS traces (
			id VARCHAR(255) PRIMARY KEY,
			operation_name TEXT NOT NULL,
			service_name TEXT NOT NULL,
			duration_ms BIGINT NOT NULL,
			timestamp TIMESTAMP NOT NULL,
			status VARCHAR(20) NOT NULL,
			path TEXT NOT NULL
		);`
		_, err := db.Exec(query)
		return err
	})

	Register(4, "alter_traces_duration_to_double", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverSQLite:
			// SQLite handles type changes flexibly, but for clarity we can try to re-declare it.
			// However, ALTER COLUMN is limited in SQLite.
			// Since we want to support floats, and SQLite allows floats in BIGINT columns anyway,
			// we don't strictly NEED to change the type, but it's good practice.
			// Actually, SQLite doesn't support ALTER COLUMN TYPE.
			return nil
		case DriverPostgres:
			query = `ALTER TABLE traces ALTER COLUMN duration_ms TYPE DOUBLE PRECISION;`
		}
		if query != "" {
			_, err := db.Exec(query)
			return err
		}
		return nil
	})

	Register(5, "add_index_to_traces_timestamp", func(db *sql.DB, dialect Dialect) error {
		query := `CREATE INDEX IF NOT EXISTS idx_traces_timestamp ON traces(timestamp);`
		_, err := db.Exec(query)
		return err
	})

	Register(6, "create_acme_certs_table", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `CREATE TABLE IF NOT EXISTS acme_certs (
				key TEXT PRIMARY KEY,
				data BYTEA NOT NULL,
				updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
			)`
		default: // sqlite
			query = `CREATE TABLE IF NOT EXISTS acme_certs (
				key TEXT PRIMARY KEY,
				data BLOB NOT NULL,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			)`
		}
		_, err := db.Exec(query)
		return err
	})

	Register(7, "add_missing_indexes", func(db *sql.DB, dialect Dialect) error {
		indexes := []string{
			`CREATE INDEX IF NOT EXISTS idx_traces_service_name ON traces(service_name);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_status ON traces(status);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_path ON traces(path);`,
			`CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);`,
		}
		for _, q := range indexes {
			if _, err := db.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})

	Register(8, "add_path_stats_bytes_total", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE path_stats ADD COLUMN IF NOT EXISTS bytes_total BIGINT NOT NULL DEFAULT 0;`
		default:
			query = `ALTER TABLE path_stats ADD COLUMN bytes_total INTEGER NOT NULL DEFAULT 0;`
		}

		if _, err := db.Exec(query); err != nil {
			if dialect.Driver == DriverSQLite && strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})

	Register(9, "create_domain_stats_table", func(db *sql.DB, dialect Dialect) error {
		var query string
		if dialect.Driver == DriverSQLite {
			query = `CREATE TABLE IF NOT EXISTS domain_stats (
				day TEXT NOT NULL,
				hour INTEGER NOT NULL,
				domain TEXT NOT NULL,
				req_count INTEGER NOT NULL DEFAULT 0,
				latency_sum_s REAL NOT NULL DEFAULT 0,
				bytes_total INTEGER NOT NULL DEFAULT 0,
				updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY(day, hour, domain)
			);`
		} else {
			query = `CREATE TABLE IF NOT EXISTS domain_stats (
				day VARCHAR(10) NOT NULL,
				hour INTEGER NOT NULL,
				domain VARCHAR(255) NOT NULL,
				req_count BIGINT NOT NULL DEFAULT 0,
				latency_sum_s DOUBLE PRECISION NOT NULL DEFAULT 0,
				bytes_total BIGINT NOT NULL DEFAULT 0,
				updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY(day, hour, domain)
			);`
		}
		_, err := db.Exec(query)
		return err
	})

	Register(10, "add_source_ip_to_traces", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE traces ADD COLUMN IF NOT EXISTS source_ip TEXT NOT NULL DEFAULT '';`
		default:
			query = `ALTER TABLE traces ADD COLUMN source_ip TEXT NOT NULL DEFAULT '';`
		}

		if _, err := db.Exec(query); err != nil {
			if dialect.Driver == DriverSQLite && strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})

	Register(11, "add_country_code_to_traces", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE traces ADD COLUMN IF NOT EXISTS country_code VARCHAR(5) NOT NULL DEFAULT '';`
		default:
			query = `ALTER TABLE traces ADD COLUMN country_code TEXT NOT NULL DEFAULT '';`
		}

		if _, err := db.Exec(query); err != nil {
			if dialect.Driver == DriverSQLite && strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})

	Register(12, "add_lockout_to_users", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_attempts INTEGER DEFAULT 0;`,
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMP;`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0;`,
				`ALTER TABLE users ADD COLUMN locked_until TIMESTAMP;`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(13, "add_user_agent_to_traces", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE traces ADD COLUMN IF NOT EXISTS user_agent TEXT NOT NULL DEFAULT '';`
		default:
			query = `ALTER TABLE traces ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';`
		}

		if _, err := db.Exec(query); err != nil {
			if dialect.Driver == DriverSQLite && strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})

	Register(14, "add_method_referer_to_traces", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS method TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS referer TEXT NOT NULL DEFAULT '';`,
			}
		default:
			queries = []string{
				`ALTER TABLE traces ADD COLUMN method TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE traces ADD COLUMN referer TEXT NOT NULL DEFAULT '';`,
			}
		}

		for _, query := range queries {
			if _, err := db.Exec(query); err != nil {
				if dialect.Driver == DriverSQLite && strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(15, "add_request_uri_to_traces", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE traces ADD COLUMN IF NOT EXISTS request_uri TEXT NOT NULL DEFAULT '';`
		default:
			query = `ALTER TABLE traces ADD COLUMN request_uri TEXT NOT NULL DEFAULT '';`
		}

		if _, err := db.Exec(query); err != nil {
			if dialect.Driver == DriverSQLite && strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})

	Register(16, "create_security_threats_table", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `CREATE TABLE IF NOT EXISTS security_threats (
				id VARCHAR(36) PRIMARY KEY,
				type TEXT NOT NULL,
				source_ip VARCHAR(45) NOT NULL,
				score DOUBLE PRECISION NOT NULL,
				details TEXT NOT NULL,
				timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
				ja3 TEXT NOT NULL DEFAULT ''
			);`
		default: // sqlite
			query = `CREATE TABLE IF NOT EXISTS security_threats (
				id TEXT PRIMARY KEY,
				type TEXT NOT NULL,
				source_ip TEXT NOT NULL,
				score REAL NOT NULL,
				details TEXT NOT NULL,
				timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
				ja3 TEXT NOT NULL DEFAULT ''
			);`
		}
		_, err := db.Exec(query)
		return err
	})

	Register(17, "add_ja3_to_traces", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE traces ADD COLUMN IF NOT EXISTS ja3 TEXT NOT NULL DEFAULT '';`
		default:
			query = `ALTER TABLE traces ADD COLUMN ja3 TEXT NOT NULL DEFAULT '';`
		}
		if _, err := db.Exec(query); err != nil {
			if dialect.Driver == DriverSQLite && strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})

	Register(18, "add_debug_info_to_traces", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS request_headers TEXT;`,
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS request_body TEXT;`,
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS response_headers TEXT;`,
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS response_body TEXT;`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE traces ADD COLUMN request_headers TEXT;`,
				`ALTER TABLE traces ADD COLUMN request_body TEXT;`,
				`ALTER TABLE traces ADD COLUMN response_headers TEXT;`,
				`ALTER TABLE traces ADD COLUMN response_body TEXT;`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(19, "convert_domain_stats_hour_to_half_hour_buckets", func(db *sql.DB, dialect Dialect) error {
		_, err := db.Exec("UPDATE domain_stats SET hour = hour * 2 WHERE hour < 24")
		return err
	})

	Register(20, "add_fingerprint_to_telemetry", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS fingerprint TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS fingerprint TEXT NOT NULL DEFAULT '';`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE traces ADD COLUMN fingerprint TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN fingerprint TEXT NOT NULL DEFAULT '';`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(21, "add_route_info_to_security_threats", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS route_id TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS request_uri TEXT NOT NULL DEFAULT '';`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE security_threats ADD COLUMN route_id TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN request_uri TEXT NOT NULL DEFAULT '';`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(22, "add_ja4_to_telemetry", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS ja4 TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS ja4 TEXT NOT NULL DEFAULT '';`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE traces ADD COLUMN ja4 TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN ja4 TEXT NOT NULL DEFAULT '';`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(23, "add_2fa_to_users", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_enabled BOOLEAN DEFAULT FALSE;`,
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_secret TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_codes TEXT NOT NULL DEFAULT '';`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE users ADD COLUMN two_factor_enabled BOOLEAN DEFAULT FALSE;`,
				`ALTER TABLE users ADD COLUMN two_factor_secret TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE users ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT '';`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(24, "create_audit_logs_table", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `CREATE TABLE IF NOT EXISTS audit_logs (
				id VARCHAR(36) PRIMARY KEY,
				user_id TEXT NOT NULL,
				action TEXT NOT NULL,
				resource TEXT NOT NULL,
				details TEXT NOT NULL,
				timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
				ip_address TEXT NOT NULL,
				signature TEXT NOT NULL DEFAULT ''
			);`
		default: // sqlite
			query = `CREATE TABLE IF NOT EXISTS audit_logs (
				id TEXT PRIMARY KEY,
				user_id TEXT NOT NULL,
				action TEXT NOT NULL,
				resource TEXT NOT NULL,
				details TEXT NOT NULL,
				timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
				ip_address TEXT NOT NULL,
				signature TEXT NOT NULL DEFAULT ''
			);`
		}
		_, err := db.Exec(query)
		return err
	})

	Register(25, "enhance_security_threats_table", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS severity TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS asn TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS action_taken TEXT NOT NULL DEFAULT '';`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE security_threats ADD COLUMN category TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN severity TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN asn TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE security_threats ADD COLUMN action_taken TEXT NOT NULL DEFAULT '';`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(26, "add_indices_to_telemetry_tables", func(db *sql.DB, dialect Dialect) error {
		tracesExists := TableExists(db, dialect, "traces")
		queries := []string{
			`CREATE INDEX IF NOT EXISTS idx_security_threats_timestamp ON security_threats(timestamp);`,
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_path ON traces(path);`,
		}
		for _, q := range queries {
			if strings.Contains(q, " ON traces(") && !tracesExists {
				continue
			}
			if _, err := db.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})
	Register(27, "add_country_code_to_security_threats", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS country_code TEXT NOT NULL DEFAULT '';`
		default: // sqlite
			query = `ALTER TABLE security_threats ADD COLUMN country_code TEXT NOT NULL DEFAULT '';`
		}
		if _, err := db.Exec(query); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})

	Register(28, "create_ip_mitigations_table", func(db *sql.DB, dialect Dialect) error {
		query := `CREATE TABLE IF NOT EXISTS ip_mitigations (
				ip VARCHAR(50) PRIMARY KEY,
				status VARCHAR(20) NOT NULL,
				reason TEXT,
				mitigated_at TIMESTAMP,
				unmitigated_at TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`
		_, err := db.Exec(query)
		return err
	})

	Register(29, "add_merkle_chain_to_audit_logs", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS previous_hash TEXT NOT NULL DEFAULT '';`
		default: // sqlite
			query = `ALTER TABLE audit_logs ADD COLUMN previous_hash TEXT NOT NULL DEFAULT '';`
		}
		if _, err := db.Exec(query); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})
	Register(30, "add_payload_headers_to_security_threats", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS request_headers TEXT;`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS request_body TEXT;`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS response_headers TEXT;`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS response_body TEXT;`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS user_agent TEXT;`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS method TEXT;`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE security_threats ADD COLUMN request_headers TEXT;`,
				`ALTER TABLE security_threats ADD COLUMN request_body TEXT;`,
				`ALTER TABLE security_threats ADD COLUMN response_headers TEXT;`,
				`ALTER TABLE security_threats ADD COLUMN response_body TEXT;`,
				`ALTER TABLE security_threats ADD COLUMN user_agent TEXT;`,
				`ALTER TABLE security_threats ADD COLUMN method TEXT;`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(31, "add_disabled_and_2fa_pending_to_users", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS disabled BOOLEAN DEFAULT FALSE;`,
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_pending BOOLEAN DEFAULT FALSE;`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE users ADD COLUMN disabled BOOLEAN DEFAULT FALSE;`,
				`ALTER TABLE users ADD COLUMN two_factor_pending BOOLEAN DEFAULT FALSE;`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(32, "add_performance_indexes_v2", func(db *sql.DB, dialect Dialect) error {
		// These indices improve performance for dashboard aggregations and security lookups.
		// Note: CREATE INDEX IF NOT EXISTS is supported by SQLite and Postgres (9.5+).
		tracesExists := TableExists(db, dialect, "traces")
		queries := []string{
			`CREATE INDEX IF NOT EXISTS idx_security_threats_source_ip ON security_threats(source_ip);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_type ON security_threats(type);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_route_id ON security_threats(route_id);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_fingerprint ON security_threats(fingerprint);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_country_code ON security_threats(country_code);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_action_taken ON security_threats(action_taken);`,
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);`,
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);`,
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_resource ON audit_logs(resource);`,
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_timestamp ON security_threats(timestamp);`,
			`CREATE INDEX IF NOT EXISTS idx_ip_mitigations_status ON ip_mitigations(status);`,
			`CREATE INDEX IF NOT EXISTS idx_ip_mitigations_mitigated_at ON ip_mitigations(mitigated_at);`,
			`CREATE INDEX IF NOT EXISTS idx_ip_mitigations_updated_at ON ip_mitigations(updated_at);`,
			`CREATE INDEX IF NOT EXISTS idx_path_stats_host ON path_stats(host);`,
			`CREATE INDEX IF NOT EXISTS idx_path_stats_path ON path_stats(path);`,
			`CREATE INDEX IF NOT EXISTS idx_domain_stats_domain ON domain_stats(domain);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_operation_name ON traces(operation_name);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_service_name ON traces(service_name);`,
		}
		for _, q := range queries {
			if strings.Contains(q, " ON traces(") && !tracesExists {
				continue
			}
			if _, err := db.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})

	Register(33, "ensure_traces_table_exists", func(db *sql.DB, dialect Dialect) error {
		// Re-create the traces table if it was dropped in previous versions.
		// This ensures compatibility and avoids errors in migrations or external tools.
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `CREATE TABLE IF NOT EXISTS traces (
				id VARCHAR(255) PRIMARY KEY,
				operation_name TEXT NOT NULL,
				service_name TEXT NOT NULL,
				duration_ms DOUBLE PRECISION NOT NULL,
				timestamp TIMESTAMP NOT NULL,
				status VARCHAR(20) NOT NULL,
				path TEXT NOT NULL,
				source_ip TEXT NOT NULL DEFAULT '',
				country_code VARCHAR(5) NOT NULL DEFAULT '',
				user_agent TEXT NOT NULL DEFAULT '',
				method TEXT NOT NULL DEFAULT '',
				referer TEXT NOT NULL DEFAULT '',
				request_uri TEXT NOT NULL DEFAULT '',
				ja3 TEXT NOT NULL DEFAULT '',
				ja4 TEXT NOT NULL DEFAULT '',
				request_headers TEXT NOT NULL DEFAULT '',
				request_body TEXT NOT NULL DEFAULT '',
				response_headers TEXT NOT NULL DEFAULT '',
				response_body TEXT NOT NULL DEFAULT '',
				fingerprint TEXT NOT NULL DEFAULT '',
				route_id TEXT NOT NULL DEFAULT ''
			);`
		default: // sqlite
			query = `CREATE TABLE IF NOT EXISTS traces (
				id TEXT PRIMARY KEY,
				operation_name TEXT NOT NULL,
				service_name TEXT NOT NULL,
				duration_ms REAL NOT NULL,
				timestamp DATETIME NOT NULL,
				status TEXT NOT NULL,
				path TEXT NOT NULL,
				source_ip TEXT NOT NULL DEFAULT '',
				country_code TEXT NOT NULL DEFAULT '',
				user_agent TEXT NOT NULL DEFAULT '',
				method TEXT NOT NULL DEFAULT '',
				referer TEXT NOT NULL DEFAULT '',
				request_uri TEXT NOT NULL DEFAULT '',
				ja3 TEXT NOT NULL DEFAULT '',
				ja4 TEXT NOT NULL DEFAULT '',
				request_headers TEXT NOT NULL DEFAULT '',
				request_body TEXT NOT NULL DEFAULT '',
				response_headers TEXT NOT NULL DEFAULT '',
				response_body TEXT NOT NULL DEFAULT '',
				fingerprint TEXT NOT NULL DEFAULT '',
				route_id TEXT NOT NULL DEFAULT ''
			);`
		}
		if _, err := db.Exec(query); err != nil {
			return err
		}

		// Ensure route_id exists even if the table already existed (as it was missed in earlier migrations).
		var alterQuery string
		switch dialect.Driver {
		case DriverPostgres:
			alterQuery = `ALTER TABLE traces ADD COLUMN IF NOT EXISTS route_id TEXT NOT NULL DEFAULT '';`
		default: // sqlite
			alterQuery = `ALTER TABLE traces ADD COLUMN route_id TEXT NOT NULL DEFAULT '';`
		}
		_, _ = db.Exec(alterQuery)

		// Re-ensure indexes exist for the (possibly newly recreated) traces table.
		indexes := []string{
			`CREATE INDEX IF NOT EXISTS idx_traces_timestamp ON traces(timestamp);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_service_name ON traces(service_name);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_status ON traces(status);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_path ON traces(path);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_operation_name ON traces(operation_name);`,
		}
		for _, idxQuery := range indexes {
			if _, err := db.Exec(idxQuery); err != nil {
				return err
			}
		}
		return nil
	})

	Register(34, "add_advanced_metrics_to_security_threats", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS confidence DOUBLE PRECISION DEFAULT 0;`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS entropy DOUBLE PRECISION DEFAULT 0;`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS cluster_size INTEGER DEFAULT 0;`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE security_threats ADD COLUMN confidence REAL DEFAULT 0;`,
				`ALTER TABLE security_threats ADD COLUMN entropy REAL DEFAULT 0;`,
				`ALTER TABLE security_threats ADD COLUMN cluster_size INTEGER DEFAULT 0;`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(35, "add_recommendation_to_security_threats", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS recommendation TEXT NOT NULL DEFAULT '';`
		default: // sqlite
			query = `ALTER TABLE security_threats ADD COLUMN recommendation TEXT NOT NULL DEFAULT '';`
		}
		if _, err := db.Exec(query); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})

	Register(36, "add_triggered_rules_to_security_threats", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS triggered_rules TEXT NOT NULL DEFAULT '';`
		default: // sqlite
			query = `ALTER TABLE security_threats ADD COLUMN triggered_rules TEXT NOT NULL DEFAULT '';`
		}
		if _, err := db.Exec(query); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})

	Register(37, "create_waf_rules_table", func(db *sql.DB, dialect Dialect) error {
		var query string
		if dialect.Driver == DriverSQLite {
			query = `CREATE TABLE IF NOT EXISTS waf_rules (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				directive TEXT NOT NULL,
				enabled INTEGER NOT NULL DEFAULT 1,
				paranoia_level INTEGER NOT NULL DEFAULT 1,
				category TEXT NOT NULL DEFAULT 'custom',
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);`
		} else {
			query = `CREATE TABLE IF NOT EXISTS waf_rules (
				id VARCHAR(255) PRIMARY KEY,
				name TEXT NOT NULL,
				directive TEXT NOT NULL,
				enabled BOOLEAN NOT NULL DEFAULT TRUE,
				paranoia_level INTEGER NOT NULL DEFAULT 1,
				category VARCHAR(255) NOT NULL DEFAULT 'custom',
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`
		}
		_, err := db.Exec(query)
		return err
	})

	Register(38, "add_reputation_to_security_threats", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS reputation DOUBLE PRECISION NOT NULL DEFAULT 0;`
		default: // sqlite
			query = `ALTER TABLE security_threats ADD COLUMN reputation DOUBLE NOT NULL DEFAULT 0;`
		}
		if _, err := db.Exec(query); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return nil
			}
			return err
		}
		return nil
	})

	Register(39, "add_breakdown_timings_to_traces", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS entrypoint_delay_ms DOUBLE PRECISION NOT NULL DEFAULT 0;`,
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS route_delay_ms DOUBLE PRECISION NOT NULL DEFAULT 0;`,
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS middleware_delay_ms DOUBLE PRECISION NOT NULL DEFAULT 0;`,
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS service_delay_ms DOUBLE PRECISION NOT NULL DEFAULT 0;`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE traces ADD COLUMN entrypoint_delay_ms DOUBLE NOT NULL DEFAULT 0;`,
				`ALTER TABLE traces ADD COLUMN route_delay_ms DOUBLE NOT NULL DEFAULT 0;`,
				`ALTER TABLE traces ADD COLUMN middleware_delay_ms DOUBLE NOT NULL DEFAULT 0;`,
				`ALTER TABLE traces ADD COLUMN service_delay_ms DOUBLE NOT NULL DEFAULT 0;`,
			}
		}
		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(40, "add_recommendation_to_traces", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS recommendation TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE traces ADD COLUMN IF NOT EXISTS reputation DOUBLE PRECISION NOT NULL DEFAULT 0;`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE traces ADD COLUMN recommendation TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE traces ADD COLUMN reputation DOUBLE NOT NULL DEFAULT 0;`,
			}
		}
		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(41, "add_indices_for_threat_explorer", func(db *sql.DB, dialect Dialect) error {
		queries := []string{
			`CREATE INDEX IF NOT EXISTS idx_security_threats_source_ip ON security_threats(source_ip);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_category ON security_threats(category);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_action_taken ON security_threats(action_taken);`,
			`CREATE INDEX IF NOT EXISTS idx_ip_mitigations_status ON ip_mitigations(status);`,
		}
		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})

	Register(42, "add_lat_lon_to_security_threats", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS latitude DOUBLE PRECISION DEFAULT 0;`,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS longitude DOUBLE PRECISION DEFAULT 0;`,
			}
		default: // sqlite
			queries = []string{
				`ALTER TABLE security_threats ADD COLUMN latitude REAL DEFAULT 0;`,
				`ALTER TABLE security_threats ADD COLUMN longitude REAL DEFAULT 0;`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(43, "create_fingerprint_mitigations_table", func(db *sql.DB, dialect Dialect) error {
		query := `CREATE TABLE IF NOT EXISTS fingerprint_mitigations (
				fingerprint VARCHAR(255) PRIMARY KEY,
				fp_type VARCHAR(10) NOT NULL,
				status VARCHAR(20) NOT NULL,
				reason TEXT,
				mitigated_at TIMESTAMP,
				unmitigated_at TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`
		if _, err := db.Exec(query); err != nil {
			return err
		}

		// Add indices
		indices := []string{
			`CREATE INDEX IF NOT EXISTS idx_fingerprint_mitigations_status ON fingerprint_mitigations(status);`,
			`CREATE INDEX IF NOT EXISTS idx_fingerprint_mitigations_type ON fingerprint_mitigations(fp_type);`,
		}
		for _, idxQuery := range indices {
			if _, err := db.Exec(idxQuery); err != nil {
				return err
			}
		}
		return nil
	})

	Register(44, "add_category_to_fingerprint_mitigations", func(db *sql.DB, dialect Dialect) error {
		query := `ALTER TABLE fingerprint_mitigations ADD COLUMN category VARCHAR(50);`
		if _, err := db.Exec(query); err != nil {
			// Ignore error if column already exists (can happen during development)
			return nil
		}
		return nil
	})

	Register(45, "rename_fingerprint_mitigations_to_user_mitigations", func(db *sql.DB, dialect Dialect) error {
		queries := []string{
			`ALTER TABLE fingerprint_mitigations RENAME TO user_mitigations;`,
		}
		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})

	Register(46, "add_ja4h_to_user_mitigations", func(db *sql.DB, dialect Dialect) error {
		query := `ALTER TABLE user_mitigations ADD COLUMN ja4h VARCHAR(255) DEFAULT '';`
		if _, err := db.Exec(query); err != nil {
			return err
		}
		return nil
	})

	Register(47, "update_user_mitigations_primary_key", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverSQLite:
			// SQLite doesn't support ALTER TABLE DROP PRIMARY KEY
			// We need to recreate the table
			queries = []string{
				`CREATE TABLE IF NOT EXISTS user_mitigations_new (
					fingerprint VARCHAR(255) NOT NULL,
					ja4h VARCHAR(255) NOT NULL DEFAULT '',
					fp_type VARCHAR(10) NOT NULL,
					status VARCHAR(20) NOT NULL,
					reason TEXT,
					category VARCHAR(50),
					mitigated_at TIMESTAMP,
					unmitigated_at TIMESTAMP,
					updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
					PRIMARY KEY (fingerprint, ja4h)
				);`,
				`INSERT INTO user_mitigations_new (fingerprint, ja4h, fp_type, status, reason, category, mitigated_at, unmitigated_at, updated_at)
				 SELECT fingerprint, ja4h, fp_type, status, reason, category, mitigated_at, unmitigated_at, updated_at FROM user_mitigations;`,
				`DROP TABLE IF EXISTS user_mitigations;`,
				`ALTER TABLE user_mitigations_new RENAME TO user_mitigations;`,
				`CREATE INDEX IF NOT EXISTS idx_user_mitigations_status ON user_mitigations(status);`,
				`CREATE INDEX IF NOT EXISTS idx_user_mitigations_type ON user_mitigations(fp_type);`,
			}
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE user_mitigations DROP CONSTRAINT IF EXISTS user_mitigations_pkey;`,
				`ALTER TABLE user_mitigations DROP CONSTRAINT IF EXISTS fingerprint_mitigations_pkey;`,
				`ALTER TABLE user_mitigations ALTER COLUMN ja4h SET NOT NULL;`,
				`ALTER TABLE user_mitigations ADD PRIMARY KEY (fingerprint, ja4h);`,
			}
		}
		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})

	Register(48, "add_ja4h_to_security_threats", func(db *sql.DB, dialect Dialect) error {
		query := `ALTER TABLE security_threats ADD COLUMN ja4h TEXT NOT NULL DEFAULT '';`
		if _, err := db.Exec(query); err != nil {
			return err
		}
		return nil
	})

	Register(49, "add_ja4h_to_traces", func(db *sql.DB, dialect Dialect) error {
		query := `ALTER TABLE traces ADD COLUMN ja4h TEXT NOT NULL DEFAULT '';`
		if _, err := db.Exec(query); err != nil {
			return err
		}
		return nil
	})

	Register(50, "remove_ja3_and_upgrade_ja4", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		if dialect.Driver == DriverSQLite {
			// SQLite doesn't support DROP COLUMN easily.
			// Since we want to ONLY use JA4+, we just leave ja3 as an empty string
			// or we can recreate the tables. Recreating is safer for "only use" requirement.
			queries = []string{
				// We don't strictly need to drop it in SQLite to "stop using" it,
				// but for a clean state we can. However, let's keep it simple
				// and just ensure ja4 columns are prioritized.
				// If the user REALLY wants it gone, we'd recreate security_threats and traces.
				// For now, let's just null it out to save space.
				`UPDATE security_threats SET ja3 = '';`,
				`UPDATE traces SET ja3 = '';`,
			}
		} else {
			// Postgres supports DROP COLUMN
			queries = []string{
				`ALTER TABLE security_threats DROP COLUMN ja3;`,
				`ALTER TABLE traces DROP COLUMN ja3;`,
			}
		}
		for _, q := range queries {
			_, _ = db.Exec(q) // Ignore errors if already dropped
		}
		return nil
	})

	Register(51, "upgrade_waf_rule_ids", func(db *sql.DB, dialect Dialect) error {
		// Update all 6-digit default rules to 7-digit range by adding '1' prefix
		// This matches the new Seed logic and avoids CRS collisions.
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = "UPDATE waf_rules SET directive = REPLACE(directive, 'id:' || id::text, 'id:1' || id::text), id = '1' || id::text WHERE LENGTH(id::text) = 6 AND (id::text LIKE '9%' OR id::text LIKE '1%' OR id::text LIKE '2%')"
		default:
			// SQLite uses ||
			query = "UPDATE waf_rules SET directive = REPLACE(directive, 'id:' || id, 'id:1' || id), id = '1' || id WHERE LENGTH(id) = 6 AND (id LIKE '9%' OR id LIKE '1%' OR id LIKE '2%')"
		}
		_, err := db.Exec(query)
		return err
	})
	Register(52, "ensure_users_have_roles", func(db *sql.DB, dialect Dialect) error {
		// Fix any users with empty or invalid roles. Default to 'viewer' if not set.
		query := "UPDATE users SET role = 'viewer' WHERE role IS NULL OR role = ''"
		_, err := db.Exec(query)
		return err
	})
	Register(53, "add_source_ips_to_security_threats", func(db *sql.DB, dialect Dialect) error {
		query := `ALTER TABLE security_threats ADD COLUMN source_ips TEXT NOT NULL DEFAULT '';`
		_, err := db.Exec(query)
		return err
	})
	Register(54, "ensure_waf_rules_id_type", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE waf_rules ALTER COLUMN id TYPE VARCHAR(255) USING id::text;`
		default:
			return nil
		}
		_, err := db.Exec(query)
		return err
	})
	Register(55, "add_gateon_management_indexes", func(db *sql.DB, dialect Dialect) error {
		queries := []string{
			// waf_rules indexes
			`CREATE INDEX IF NOT EXISTS idx_waf_rules_enabled ON waf_rules(enabled);`,
			`CREATE INDEX IF NOT EXISTS idx_waf_rules_category ON waf_rules(category);`,
			`CREATE INDEX IF NOT EXISTS idx_waf_rules_paranoia_level ON waf_rules(paranoia_level);`,
			`CREATE INDEX IF NOT EXISTS idx_waf_rules_category_enabled ON waf_rules(category, enabled);`,

			// security_threats indexes
			`CREATE INDEX IF NOT EXISTS idx_security_threats_ja4 ON security_threats(ja4);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_ja4h ON security_threats(ja4h);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_ja4_ja4h ON security_threats(ja4, ja4h);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_ts_cat ON security_threats(timestamp, category);`,
			`CREATE INDEX IF NOT EXISTS idx_security_threats_ts_action ON security_threats(timestamp, action_taken);`,

			// traces indexes
			`CREATE INDEX IF NOT EXISTS idx_traces_ja4 ON traces(ja4);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_ja4h ON traces(ja4h);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_source_ip ON traces(source_ip);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_ts_status ON traces(timestamp, status);`,
			`CREATE INDEX IF NOT EXISTS idx_traces_path_ts ON traces(path, timestamp);`,

			// audit_logs indexes
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_user_ts ON audit_logs(user_id, timestamp);`,
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_action_ts ON audit_logs(action, timestamp);`,

			// path_stats & domain_stats indexes
			`CREATE INDEX IF NOT EXISTS idx_path_stats_updated_at ON path_stats(updated_at);`,
			`CREATE INDEX IF NOT EXISTS idx_path_stats_host_path ON path_stats(host, path);`,
			`CREATE INDEX IF NOT EXISTS idx_domain_stats_updated_at ON domain_stats(updated_at);`,

			// user_mitigations & ip_mitigations indexes
			`CREATE INDEX IF NOT EXISTS idx_user_mitigations_updated_at ON user_mitigations(updated_at);`,
			`CREATE INDEX IF NOT EXISTS idx_user_mitigations_status_fp ON user_mitigations(status, fingerprint);`,
			`CREATE INDEX IF NOT EXISTS idx_ip_mitigations_status_updated ON ip_mitigations(status, updated_at);`,

			// users indexes
			`CREATE INDEX IF NOT EXISTS idx_users_role_created ON users(role, created_at);`,
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				errStr := strings.ToLower(err.Error())
				if strings.Contains(errStr, "already exists") || strings.Contains(errStr, "duplicate") ||
					strings.Contains(errStr, "no such table") || strings.Contains(errStr, "does not exist") {
					continue
				}
				return err
			}
		}
		return nil
	})

	Register(56, "create_config_tables", func(db *sql.DB, dialect Dialect) error {
		queries := []string{
			`CREATE TABLE IF NOT EXISTS routes (
				id VARCHAR(255) PRIMARY KEY,
				name TEXT NOT NULL,
				type VARCHAR(20) NOT NULL,
				entrypoints TEXT NOT NULL,
				rule TEXT NOT NULL,
				priority INTEGER NOT NULL DEFAULT 0,
				middlewares TEXT NOT NULL,
				service_id VARCHAR(255) NOT NULL,
				tls_config TEXT NOT NULL DEFAULT '',
				disabled BOOLEAN DEFAULT FALSE,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`,
			`CREATE TABLE IF NOT EXISTS services (
				id VARCHAR(255) PRIMARY KEY,
				name TEXT NOT NULL,
				type VARCHAR(20) NOT NULL,
				config TEXT NOT NULL,
				load_balancer TEXT NOT NULL DEFAULT '',
				health_check TEXT NOT NULL DEFAULT '',
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`,
			`CREATE TABLE IF NOT EXISTS entrypoints (
				id VARCHAR(255) PRIMARY KEY,
				name TEXT NOT NULL,
				address TEXT NOT NULL,
				protocol VARCHAR(10) NOT NULL,
				http_config TEXT NOT NULL DEFAULT '',
				tls_config TEXT NOT NULL DEFAULT '',
				quic_config TEXT NOT NULL DEFAULT '',
				forwarded_headers TEXT NOT NULL DEFAULT '',
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`,
			`CREATE TABLE IF NOT EXISTS middlewares (
				id VARCHAR(255) PRIMARY KEY,
				name TEXT NOT NULL,
				type VARCHAR(50) NOT NULL,
				config TEXT NOT NULL,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`,
			`CREATE TABLE IF NOT EXISTS tls_options (
				id VARCHAR(255) PRIMARY KEY,
				min_version VARCHAR(20) DEFAULT '',
				max_version VARCHAR(20) DEFAULT '',
				cipher_suites TEXT NOT NULL DEFAULT '',
				curve_preferences TEXT NOT NULL DEFAULT '',
				alpn TEXT NOT NULL DEFAULT '',
				client_auth TEXT NOT NULL DEFAULT '',
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`,
		}
		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})

	Register(57, "update_config_tables_schema", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				// services
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS backend_type TEXT NOT NULL DEFAULT 'http';`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS load_balancer_policy TEXT NOT NULL DEFAULT 'round_robin';`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS health_check_path TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS weighted_targets TEXT NOT NULL DEFAULT '[]';`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS discovery_url TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS tls_client_config TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS health_check_port INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS health_check_protocol TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS health_check_type INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS l4_health_check_interval_ms INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS l4_health_check_timeout_ms INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS l4_udp_session_timeout_s INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS l4_proxy_protocol BOOLEAN NOT NULL DEFAULT FALSE;`,

				// tls_options
				// name was written by DBTLSOptionRegistry.Update and selected by its
				// load path, but no migration ever added it, so saving a TLS option
				// failed and loading returned nothing on every dialect.
				`ALTER TABLE tls_options ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN IF NOT EXISTS min_tls_version TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN IF NOT EXISTS max_tls_version TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN IF NOT EXISTS alpn_protocols TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN IF NOT EXISTS client_auth_type TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN IF NOT EXISTS client_authority_ids TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN IF NOT EXISTS prefer_server_cipher_suites BOOLEAN NOT NULL DEFAULT FALSE;`,
				`ALTER TABLE tls_options ADD COLUMN IF NOT EXISTS sni_strict BOOLEAN NOT NULL DEFAULT FALSE;`,
			}
		default: // sqlite and others
			queries = []string{
				// services
				`ALTER TABLE services ADD COLUMN backend_type TEXT NOT NULL DEFAULT 'http';`,
				`ALTER TABLE services ADD COLUMN load_balancer_policy TEXT NOT NULL DEFAULT 'round_robin';`,
				`ALTER TABLE services ADD COLUMN health_check_path TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE services ADD COLUMN weighted_targets TEXT NOT NULL DEFAULT '[]';`,
				`ALTER TABLE services ADD COLUMN discovery_url TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE services ADD COLUMN tls_client_config TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE services ADD COLUMN health_check_port INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE services ADD COLUMN health_check_protocol TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE services ADD COLUMN health_check_type INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE services ADD COLUMN l4_health_check_interval_ms INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE services ADD COLUMN l4_health_check_timeout_ms INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE services ADD COLUMN l4_udp_session_timeout_s INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE services ADD COLUMN l4_proxy_protocol BOOLEAN NOT NULL DEFAULT 0;`,

				// tls_options
				`ALTER TABLE tls_options ADD COLUMN name TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN min_tls_version TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN max_tls_version TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN alpn_protocols TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN client_auth_type TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN client_authority_ids TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE tls_options ADD COLUMN prefer_server_cipher_suites BOOLEAN NOT NULL DEFAULT 0;`,
				`ALTER TABLE tls_options ADD COLUMN sni_strict BOOLEAN NOT NULL DEFAULT 0;`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				// Ignore errors about columns already existing for non-Postgres
				if dialect.Driver != DriverPostgres && strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					continue
				}
				if dialect.Driver == DriverSQLite && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
					continue
				}
				return err
			}
		}

		// Optional: Data migration from old columns to new columns
		_, _ = db.Exec("UPDATE services SET backend_type = type WHERE backend_type = 'http' AND type != ''")
		_, _ = db.Exec("UPDATE services SET load_balancer_policy = load_balancer WHERE load_balancer_policy = 'round_robin' AND load_balancer != ''")
		_, _ = db.Exec("UPDATE services SET health_check_path = health_check WHERE health_check_path = '' AND health_check != ''")

		_, _ = db.Exec("UPDATE tls_options SET min_tls_version = min_version WHERE min_tls_version = '' AND min_version != ''")
		_, _ = db.Exec("UPDATE tls_options SET max_tls_version = max_version WHERE max_tls_version = '' AND max_version != ''")
		_, _ = db.Exec("UPDATE tls_options SET alpn_protocols = alpn WHERE alpn_protocols = '' AND alpn != ''")
		_, _ = db.Exec("UPDATE tls_options SET client_auth_type = client_auth WHERE client_auth_type = '' AND client_auth != ''")

		return nil
	})

	Register(58, "align_entrypoints_schema", func(db *sql.DB, dialect Dialect) error {
		var queries []string
		switch dialect.Driver {
		case DriverPostgres:
			queries = []string{
				`ALTER TABLE entrypoints ADD COLUMN IF NOT EXISTS type INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE entrypoints ADD COLUMN IF NOT EXISTS protocols TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE entrypoints ADD COLUMN IF NOT EXISTS read_timeout_ms INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE entrypoints ADD COLUMN IF NOT EXISTS write_timeout_ms INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE entrypoints ADD COLUMN IF NOT EXISTS max_connections INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE entrypoints ADD COLUMN IF NOT EXISTS access_log_enabled BOOLEAN NOT NULL DEFAULT FALSE;`,
			}
		default: // sqlite and others
			queries = []string{
				`ALTER TABLE entrypoints ADD COLUMN type INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE entrypoints ADD COLUMN protocols TEXT NOT NULL DEFAULT '';`,
				`ALTER TABLE entrypoints ADD COLUMN read_timeout_ms INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE entrypoints ADD COLUMN write_timeout_ms INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE entrypoints ADD COLUMN max_connections INTEGER NOT NULL DEFAULT 0;`,
				`ALTER TABLE entrypoints ADD COLUMN access_log_enabled BOOLEAN NOT NULL DEFAULT 0;`,
			}
		}

		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				if dialect.Driver != DriverPostgres && (strings.Contains(strings.ToLower(err.Error()), "duplicate column") || strings.Contains(strings.ToLower(err.Error()), "already exists")) {
					continue
				}
				return err
			}
		}
		return nil
	})

	// Migration 56 created the services table with the legacy NOT NULL columns
	// "type" and "config", which migration 57 superseded by backend_type and the
	// dedicated target/health-check columns. Nothing writes the legacy columns
	// any more, so every service insert on a schema created by migration 56
	// fails with "NOT NULL constraint failed: services.type", leaving the
	// gateway without any backend. Their contents were copied over by migration
	// 57, so the obsolete columns can be dropped.
	Register(59, "drop_legacy_services_columns", func(db *sql.DB, dialect Dialect) error {
		legacyColumns := []string{"type", "config", "load_balancer", "health_check"}

		for _, column := range legacyColumns {
			query := fmt.Sprintf("ALTER TABLE services DROP COLUMN %s;", column)
			if dialect.Driver == DriverPostgres {
				query = fmt.Sprintf("ALTER TABLE services DROP COLUMN IF EXISTS %s;", column)
			}
			if _, err := db.Exec(query); err != nil {
				errStr := strings.ToLower(err.Error())
				if strings.Contains(errStr, "no such column") || strings.Contains(errStr, "does not exist") ||
					strings.Contains(errStr, "no such table") {
					continue
				}
				return err
			}
		}
		return nil
	})

	// The WAF engine moved from Coraza to gwaf, and with it the rule format
	// from SecLang text to a typed definition. Three things change here.
	//
	// The `definition` column holds the new format and `format` records which
	// one a row is in, so a rule that has not been converted is identifiable
	// rather than merely broken. `directive` is deliberately kept: it is the
	// operator's original text, it is the only record of what an unconverted
	// rule was meant to do, and dropping it would make a failed conversion
	// unrecoverable.
	//
	// gateon's own default rules are no longer rows at all — they are compiled
	// into the binary — so the seeded copies are removed. They are identified
	// by ID against the frozen list of what gateon seeded, never by "everything
	// that looks like a default", so an operator's edited copy of a default is
	// left alone for the conversion step to handle.
	Register(60, "waf_rules_typed_definition", func(db *sql.DB, dialect Dialect) error {
		if !TableExists(db, dialect, "waf_rules") {
			return nil
		}

		const textType = "TEXT"
		for _, col := range []struct{ name, spec string }{
			{"definition", textType},
			{"format", "VARCHAR(32)"},
			{"conversion_note", textType},
		} {
			query := fmt.Sprintf("ALTER TABLE waf_rules ADD COLUMN %s %s", col.name, col.spec)
			if dialect.Driver == DriverPostgres {
				query = fmt.Sprintf("ALTER TABLE waf_rules ADD COLUMN IF NOT EXISTS %s %s", col.name, col.spec)
			}
			if _, err := db.Exec(query); err != nil {
				errStr := strings.ToLower(err.Error())
				if strings.Contains(errStr, "duplicate column") || strings.Contains(errStr, "already exists") {
					continue
				}
				return err
			}
		}

		// Everything still on the old format is marked as such. The store
		// refuses to load a seclang row, so an unconverted rule stops being
		// enforced rather than being guessed at.
		if _, err := db.Exec(dialect.Rebind(
			"UPDATE waf_rules SET format = ? WHERE format IS NULL OR format = ''"),
			"seclang"); err != nil {
			return err
		}

		return deleteSeededWAFRules(db, dialect)
	})

	// Rule exceptions get a table of their own.
	//
	// They used to be generated SecLang rules containing ctl:ruleRemoveById,
	// which made a suppression indistinguishable from a detection: it appeared
	// in the rule list, carried a rule ID, and could be edited into something
	// that suppressed more than intended. An exception is a different kind of
	// object and is stored as one.
	Register(61, "create_waf_exceptions_table", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `CREATE TABLE IF NOT EXISTS waf_exceptions (
				id VARCHAR(255) PRIMARY KEY,
				rule_id BIGINT NOT NULL,
				path TEXT NOT NULL DEFAULT '',
				target VARCHAR(64) NOT NULL DEFAULT '',
				key_name VARCHAR(255) NOT NULL DEFAULT '',
				note TEXT NOT NULL DEFAULT '',
				enabled BOOLEAN NOT NULL DEFAULT TRUE,
				created_at TIMESTAMPTZ NOT NULL
			)`
		default:
			query = `CREATE TABLE IF NOT EXISTS waf_exceptions (
				id TEXT PRIMARY KEY,
				rule_id INTEGER NOT NULL,
				path TEXT NOT NULL DEFAULT '',
				target TEXT NOT NULL DEFAULT '',
				key_name TEXT NOT NULL DEFAULT '',
				note TEXT NOT NULL DEFAULT '',
				enabled BOOLEAN NOT NULL DEFAULT TRUE,
				created_at DATETIME NOT NULL
			)`
		}
		if _, err := db.Exec(query); err != nil {
			return err
		}
		idx := "CREATE INDEX IF NOT EXISTS idx_waf_exceptions_rule ON waf_exceptions (rule_id)"
		_, err := db.Exec(idx)
		return err
	})

	// security_threats.id was sized VARCHAR(36) — a UUID — but nothing writing
	// to it produces a UUID. Every producer builds a composite correlation key:
	// "waf-blocked-<route>-<nanos>", "anomaly-bruteforce-<ip>-<nanos>",
	// "rep-block-<ip>-<fingerprint>". A route name or an IPv6 address takes
	// those well past 36 characters.
	//
	// SQLite declares the column TEXT and ignores the length entirely, so this
	// never showed up there. On Postgres the insert fails — and
	// because the flush writes the batch in one transaction, the first
	// oversized row aborted it and took every other threat in the batch with it
	// (Postgres 25P02). The Security Hub, threat explorer and everything derived
	// from security_threats were empty on those engines while the WAF was
	// blocking correctly and logging that it had.
	//
	// 255 matches what the newer tables here already use for an id.
	Register(62, "widen_security_threats_id", func(db *sql.DB, dialect Dialect) error {
		var query string
		switch dialect.Driver {
		case DriverPostgres:
			query = `ALTER TABLE security_threats ALTER COLUMN id TYPE VARCHAR(255)`
		default:
			// SQLite's column is TEXT and has no length to widen. Returning nil
			// still records the migration as applied, which is what keeps the
			// version numbers aligned across engines.
			return nil
		}
		_, err := db.Exec(query)
		return err
	})

	// Service health-check thresholds (proto fields 16 and 17) had no column.
	// Once setup has run every service is kept here, so the thresholds an
	// operator set were used until the next restart and then silently read
	// back as zero -- which health_check.go treats as "use the defaults".
	Register(63, "services_health_thresholds", func(db *sql.DB, dialect Dialect) error {
		if dialect.Driver == DriverPostgres {
			return addColumns(db, dialect,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS unhealthy_threshold INTEGER NOT NULL DEFAULT 0`,
				`ALTER TABLE services ADD COLUMN IF NOT EXISTS healthy_threshold INTEGER NOT NULL DEFAULT 0`)
		}
		return addColumns(db, dialect,
			`ALTER TABLE services ADD COLUMN unhealthy_threshold INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE services ADD COLUMN healthy_threshold INTEGER NOT NULL DEFAULT 0`)
	})

	// A WASM middleware's module (proto field wasm_blob) had no column, so after
	// a restart the middleware came back with no module and every route using
	// it refused to build.
	Register(64, "middlewares_wasm_blob", func(db *sql.DB, dialect Dialect) error {
		if dialect.Driver == DriverPostgres {
			return addColumns(db, dialect, `ALTER TABLE middlewares ADD COLUMN IF NOT EXISTS wasm_blob BYTEA`)
		}
		return addColumns(db, dialect, `ALTER TABLE middlewares ADD COLUMN wasm_blob BLOB`)
	})

	// Signing out cleared the cookie and nothing else: the PASETO it held kept
	// working until it expired, so a copied cookie outlived the sign-out meant
	// to end it. The epoch is a per-account count of sign-outs that the session
	// binding includes (internal/auth/revocation.go); a sign-out advances it and
	// every session the account had stops matching. Every existing row starts
	// at 0, which the binding leaves out, so no session is ended by the upgrade.
	Register(65, "users_session_epoch", func(db *sql.DB, dialect Dialect) error {
		if dialect.Driver == DriverPostgres {
			return addColumns(db, dialect,
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS session_epoch INTEGER NOT NULL DEFAULT 0`)
		}
		return addColumns(db, dialect, `ALTER TABLE users ADD COLUMN session_epoch INTEGER NOT NULL DEFAULT 0`)
	})

	// An automatic address shun used to hold until an operator released it.
	// It now lapses at expires_at (ADR 0031); an operator's block keeps a NULL
	// one and holds until released. Rows written before this carry no expiry,
	// and the automatic ones among them get the one they would have been
	// given: the first rung, from when they were written (lapseLegacyShuns).
	Register(66, "ip_mitigations_expires_at", func(db *sql.DB, dialect Dialect) error {
		stmt := `ALTER TABLE ip_mitigations ADD COLUMN expires_at TIMESTAMP`
		if dialect.Driver == DriverPostgres {
			stmt = `ALTER TABLE ip_mitigations ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP`
		}
		if err := addColumns(db, dialect, stmt); err != nil {
			return err
		}
		return lapseLegacyShuns(db, dialect)
	})

	// ADR 0050. Two things the management plane's sign-in and scrape paths
	// needed somewhere to keep:
	//   - api_tokens: long-lived, scoped credentials an administrator issues to
	//     a scraper, so /metrics no longer needs an eight-hour user session
	//     refreshed by a script. Only a SHA-256 of each token is stored.
	//   - users.login_sources: the source prefixes (an IPv4 /24, an IPv6 /64)
	//     an account has signed in from, at most eight. When guesses spread over
	//     many sources put an account under attack, these are the sources still
	//     allowed to try, so the owner is not locked out with the attacker.
	// Both start empty, so nothing an upgraded install does changes until an
	// administrator issues a token or an account signs in.
	Register(67, "api_tokens_and_login_sources", func(db *sql.DB, dialect Dialect) error {
		tokens := `CREATE TABLE IF NOT EXISTS api_tokens (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			hint TEXT NOT NULL DEFAULT '',
			scopes TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL,
			last_used_at TIMESTAMP,
			expires_at TIMESTAMP
		)`
		if _, err := db.Exec(tokens); err != nil {
			return fmt.Errorf("create api_tokens: %w", err)
		}
		column := `ALTER TABLE users ADD COLUMN login_sources TEXT NOT NULL DEFAULT ''`
		if dialect.Driver == DriverPostgres {
			column = `ALTER TABLE users ADD COLUMN IF NOT EXISTS login_sources TEXT NOT NULL DEFAULT ''`
		}
		return addColumns(db, dialect, column)
	})

	// ADR 0059. A stored threat says whether it is held against its source.
	// Observed (a detection a control let through) and unattributed (a threat
	// its source did not choose to send) were not persisted, and the analysis
	// engine reads stored threats: it counted both against the address, its
	// own findings of earlier passes among them. Rows written before this get
	// what their type says of them (markLegacyThreats).
	Register(69, "security_threats_held_against_source", func(db *sql.DB, dialect Dialect) error {
		observed := `ALTER TABLE security_threats ADD COLUMN observed BOOLEAN NOT NULL DEFAULT FALSE`
		unattributed := `ALTER TABLE security_threats ADD COLUMN unattributed BOOLEAN NOT NULL DEFAULT FALSE`
		if dialect.Driver == DriverPostgres {
			observed = `ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS observed BOOLEAN NOT NULL DEFAULT FALSE`
			unattributed = `ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS unattributed BOOLEAN NOT NULL DEFAULT FALSE`
		}
		if err := addColumns(db, dialect, observed, unattributed); err != nil {
			return err
		}
		return markLegacyThreats(db, dialect)
	})

	// ADR 0064. A route says which of its responses are streams
	// (Route.stream_mode): 0 is auto -- a 200 text/event-stream with no length
	// -- which is what every route did before, so every existing row keeps it.
	Register(70, "routes_stream_mode", func(db *sql.DB, dialect Dialect) error {
		stmt := `ALTER TABLE routes ADD COLUMN stream_mode INTEGER NOT NULL DEFAULT 0`
		if dialect.Driver == DriverPostgres {
			stmt = `ALTER TABLE routes ADD COLUMN IF NOT EXISTS stream_mode INTEGER NOT NULL DEFAULT 0`
		}
		return addColumns(db, dialect, stmt)
	})

	// The fingerprint checks read user_mitigations by "fingerprint = ? OR
	// ja4h = ?". The primary key (fingerprint, ja4h) serves only the first
	// half, so every check scanned the table for the second. And the prune of
	// lapsed address shuns reads ip_mitigations by expires_at, which nothing
	// indexed. Both are new indexes rather than edits to the migrations that
	// made the tables, which have shipped.
	Register(71, "mitigation_lookup_indexes", func(db *sql.DB, _ Dialect) error {
		for _, stmt := range []string{
			`CREATE INDEX IF NOT EXISTS idx_user_mitigations_ja4h ON user_mitigations(ja4h)`,
			`CREATE INDEX IF NOT EXISTS idx_ip_mitigations_expires_at ON ip_mitigations(expires_at)`,
		} {
			if _, err := db.Exec(stmt); err != nil {
				return fmt.Errorf("%s: %w", stmt, err)
			}
		}
		return nil
	})

	// A TOTP code was accepted for as long as it was valid -- its 30-second
	// step and one either side -- however many times it was presented, so a
	// code read over a shoulder or out of a proxy log signed in again with the
	// password (review L1). two_factor_last_step is the last time step a code
	// was accepted for; a code for that step or an earlier one is refused. It
	// is in the shared database, and advanced by a conditional UPDATE, so two
	// replicas cannot both accept one code. 0 is "none yet": every real step is
	// far above it.
	Register(72, "users_two_factor_last_step", func(db *sql.DB, dialect Dialect) error {
		if dialect.Driver == DriverPostgres {
			return addColumns(db, dialect,
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_last_step BIGINT NOT NULL DEFAULT 0`)
		}
		return addColumns(db, dialect, `ALTER TABLE users ADD COLUMN two_factor_last_step INTEGER NOT NULL DEFAULT 0`)
	})

	// api_tokens moves onto storm (ADR 0111), whose SQLite code writes every
	// instant as stormSQLiteTime. modernc wrote them as time.Time.String(),
	// "2026-12-05 13:01:02 +0000 UTC". SQLite compares the text, and ' '
	// sorts before 'T', so on the day of an upgrade a token made before it
	// listed as older than one made after it at an earlier hour. Both forms
	// read back as the same instant, so the release before this one reads the
	// rewritten rows; only the order needed one form. Postgres stores an
	// instant, not text, and has nothing to rewrite.
	Register(73, "api_tokens_storm_timestamps", func(db *sql.DB, dialect Dialect) error {
		if dialect.Driver != DriverSQLite {
			return nil
		}
		return rewriteSQLiteTimes(db, "api_tokens", "id", "created_at", "last_used_at", "expires_at")
	})

	// ADR 0114. A refusal repeated inside a window -- a shunned address
	// retrying, a rate-limited client, a geofenced country -- is folded into
	// the row of its first occurrence, and hits says how many requests that
	// row stands for. Every row written before this stands for one request,
	// which is the default. Additive: the release before this one does not
	// read the column, and counts a folded row once after a rollback.
	Register(74, "security_threats_hits", func(db *sql.DB, dialect Dialect) error {
		if dialect.Driver == DriverPostgres {
			return addColumns(db, dialect,
				`ALTER TABLE security_threats ADD COLUMN IF NOT EXISTS hits INTEGER NOT NULL DEFAULT 1`)
		}
		return addColumns(db, dialect, `ALTER TABLE security_threats ADD COLUMN hits INTEGER NOT NULL DEFAULT 1`)
	})

	// ADR 0115. The certificates the gateway obtains itself -- Cloudflare
	// Origin CA, and later Let's Encrypt over DNS-01 -- with what renewing
	// them needs. The database holds them so replicas share one certificate.
	// A new table: the release before this one never reads it.
	Register(75, "managed_certificates", func(db *sql.DB, _ Dialect) error {
		stmts := []string{`CREATE TABLE IF NOT EXISTS managed_certificates (
			id TEXT PRIMARY KEY,
			hosts TEXT NOT NULL,
			issuer TEXT NOT NULL,
			key_type TEXT NOT NULL DEFAULT 'ecdsa-p256',
			zone_id TEXT NOT NULL DEFAULT '',
			provider_cert_id TEXT NOT NULL DEFAULT '',
			cert_pem TEXT NOT NULL,
			key_pem TEXT NOT NULL,
			not_after TIMESTAMP NOT NULL,
			renew_after TIMESTAMP NOT NULL,
			last_attempt_at TIMESTAMP,
			last_error TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL
		)`,
			`CREATE INDEX IF NOT EXISTS idx_managed_certificates_renew_after ON managed_certificates(renew_after)`,
		}
		for _, q := range stmts {
			if _, err := db.Exec(q); err != nil {
				return fmt.Errorf("create managed_certificates: %w", err)
			}
		}
		return nil
	})
	Register(76, "service_ca", func(db *sql.DB, dialect Dialect) error {
		bigint := "BIGINT"
		if dialect.Driver == DriverSQLite {
			bigint = "INTEGER"
		}
		stmts := []string{`CREATE TABLE IF NOT EXISTS service_ca (
			id TEXT PRIMARY KEY,
			cert_pem TEXT NOT NULL,
			key_pem TEXT NOT NULL,
			crl_pem TEXT NOT NULL DEFAULT '',
			crl_number ` + bigint + ` NOT NULL DEFAULT 0,
			crl_next_update TIMESTAMP,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL
		)`,
			`CREATE TABLE IF NOT EXISTS service_instance_certificates (
			serial TEXT PRIMARY KEY,
			service_id TEXT NOT NULL,
			instance TEXT NOT NULL,
			fingerprint TEXT NOT NULL,
			not_after TIMESTAMP NOT NULL,
			issued_at TIMESTAMP NOT NULL,
			issued_by TEXT NOT NULL DEFAULT '',
			revoked_at TIMESTAMP
		)`,
			`CREATE INDEX IF NOT EXISTS idx_service_instance_certificates_service ON service_instance_certificates(service_id)`,
		}
		for _, q := range stmts {
			if _, err := db.Exec(q); err != nil {
				return fmt.Errorf("create service CA tables: %w", err)
			}
		}
		return nil
	})
}

// stormSQLiteTime is how storm's SQLite code stores an instant: UTC, fixed
// width, so text order is time order. Frozen with the migration that uses it;
// a test holds it to storm's sqlitedrv.TimestampFormat.
const stormSQLiteTime = "2006-01-02T15:04:05.000000000Z"

// rewriteSQLiteTimes rewrites the instants in table's cols into
// stormSQLiteTime, in one transaction. key is the table's single-column
// primary key. A value the driver did not read as an instant -- NULL, or text
// that is not a time -- is left as it was: a migration does not get to guess.
// It reads the table into memory, so it is for small tables: api_tokens holds
// at most apitoken.MaxActive (50) rows.
func rewriteSQLiteTimes(db *sql.DB, table, key string, cols ...string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Every name is a constant of the migration that calls this.
	rows, err := tx.Query("SELECT " + key + ", " + strings.Join(cols, ", ") + " FROM " + table) // #nosec G202
	if err != nil {
		return fmt.Errorf("read %s: %w", table, err)
	}
	type rewrite struct {
		id   string
		vals []any
	}
	var pending []rewrite
	for rows.Next() {
		r := rewrite{vals: make([]any, len(cols))}
		dest := []any{&r.id}
		for i := range r.vals {
			dest = append(dest, &r.vals[i])
		}
		if err := rows.Scan(dest...); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read %s: %w", table, err)
		}
		for i, v := range r.vals {
			if t, ok := v.(time.Time); ok {
				r.vals[i] = t.UTC().Format(stormSQLiteTime)
			}
		}
		pending = append(pending, r)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	set := make([]string, len(cols))
	for i, c := range cols {
		set[i] = c + " = ?"
	}
	update := "UPDATE " + table + " SET " + strings.Join(set, ", ") + " WHERE " + key + " = ?" // #nosec G202
	for _, r := range pending {
		if _, err := tx.Exec(update, append(r.vals, r.id)...); err != nil {
			return fmt.Errorf("rewrite %s %s: %w", table, r.id, err)
		}
	}
	return tx.Commit()
}

// legacyObservedThreatTypes are the types only a control that let the request
// through recorded before migration 69: an audit-only or below-threshold WAF
// match (ADR 0055), the recognisers, body entropy, behavioural profiling and a
// device posture change (ADR 0059), and a CORS violation, which the CORS
// middleware records and serves (added before migration 69 was released,
// review 3 F3). Frozen: it describes what was written.
var legacyObservedThreatTypes = []string{
	"waf_detected", "xss_detected", "sqli_detected", "generic_attack", "gambling_detected",
	"php_vulnerability", "file_upload_attempt", "high_entropy_payload", "behavioral_anomaly",
	"api_fuzzing", "probe_detected", "dga_detected", "device_posture_change", "cors_violation",
}

// markLegacyThreats gives the rows written before migration 69 the flags the
// gateway would have written: observed for a detection-only type whose row
// records no refusal, unattributed for a leak found in a response (ADR 0055's
// data_exposure). A type is the only thing an old row says about it; an
// analysis-engine finding or a WASM guest's threat cannot be told from one, and
// is left held -- the engine reads the most recent thousand threats, and these
// age out of it.
func markLegacyThreats(db *sql.DB, dialect Dialect) error {
	observed := dialect.Rebind(`UPDATE security_threats SET observed = TRUE
		WHERE type = ? AND COALESCE(action_taken, '') NOT IN ('blocked', 'challenged', 'shunned')`)
	for _, typ := range legacyObservedThreatTypes {
		if _, err := db.Exec(observed, typ); err != nil {
			return fmt.Errorf("mark stored %s threats observed: %w", typ, err)
		}
	}
	unattributed := dialect.Rebind(`UPDATE security_threats SET unattributed = TRUE WHERE type = ?`)
	if _, err := db.Exec(unattributed, "data_exposure"); err != nil {
		return fmt.Errorf("mark stored data exposures unattributed: %w", err)
	}
	return nil
}

// legacyShunFirstRung is how long the first automatic shun lasted when
// migration 66 introduced the expiry. Frozen: it describes what the migration
// did, so a later change to the ladder must not change it.
const legacyShunFirstRung = 15 * time.Minute

// legacyAutomaticShunReasons are the reasons the automatic shun paths wrote
// before migration 66 -- the address shun, the anomaly detector, alert
// playbooks, the alerting manager's autonomous mitigation and the incident
// responder. An operator's block was written as "Manual recommendation applied
// via API" or with the reason the operator gave. Frozen, for the same reason.
var legacyAutomaticShunReasons = []string{
	"IP shunning triggered", "Anomaly detection: ", "Alert playbook: ",
	"Autonomous mitigation", "correlated critical incident: ",
}

// legacyShun is one row lapseLegacyShuns gives an expiry to.
type legacyShun struct {
	ip  string
	end time.Time
}

// lapseLegacyShuns gives each automatic shun written before migration 66 the
// expiry it would have had: legacyShunFirstRung after it was written. Most of
// them lapse at once. They were earned under rules ADR 0029 replaced -- three
// JA4+ strings, rate-limit refusals counted -- and were the widest and longest
// decisions the gateway had taken on its own; an address still attacking
// earns a new shun within minutes. An operator's block keeps no expiry.
func lapseLegacyShuns(db *sql.DB, dialect Dialect) error {
	shuns, err := legacyAutomaticShuns(db, dialect)
	if err != nil {
		return err
	}
	update := dialect.Rebind(`UPDATE ip_mitigations SET expires_at = ? WHERE ip = ? AND expires_at IS NULL`)
	for _, sh := range shuns {
		if _, err := db.Exec(update, sh.end.UTC().Format(time.DateTime), sh.ip); err != nil {
			return fmt.Errorf("lapse the legacy shun of %s: %w", sh.ip, err)
		}
	}
	return nil
}

// legacyAutomaticShuns reads the shuns in force with no expiry whose reason an
// automatic path wrote, and when each would lapse. A row with no time written
// lapses now.
func legacyAutomaticShuns(db *sql.DB, dialect Dialect) ([]legacyShun, error) {
	rows, err := db.Query(dialect.Rebind(
		`SELECT ip, COALESCE(reason, ''), mitigated_at FROM ip_mitigations WHERE status = 'mitigated' AND expires_at IS NULL`))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []legacyShun
	for rows.Next() {
		var ip, reason string
		var at sql.NullTime
		if err := rows.Scan(&ip, &reason, &at); err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(legacyAutomaticShunReasons, func(p string) bool { return strings.HasPrefix(reason, p) }) {
			continue
		}
		end := time.Now()
		if at.Valid {
			end = at.Time.Add(legacyShunFirstRung)
		}
		out = append(out, legacyShun{ip: ip, end: end})
	}
	return out, rows.Err()
}

// addColumns runs ADD COLUMN statements. Postgres's carry IF NOT EXISTS;
// SQLite has no such clause for columns, so its "duplicate column name" error
// is taken as the same answer.
func addColumns(db *sql.DB, dialect Dialect, statements ...string) error {
	for _, stmt := range statements {
		if _, err := db.Exec(stmt); err != nil {
			if dialect.Driver == DriverSQLite && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
				continue
			}
			return fmt.Errorf("%s: %w", stmt, err)
		}
	}
	return nil
}

// seededWAFRuleIDs are the rules gateon used to seed into waf_rules and now
// compiles into the binary. The list is frozen: it describes history, so
// regenerating it from current code would make the migration meaningless.
var seededWAFRuleIDs = []string{
	"1900300", "1900015", "1210001", "1210002", "1210003", "1210004",
	"1900001", "1900012", "1900013", "1900011", "1900010",
	"1900400", "1900401", "1900402",
	"1910000", "1910001", "1910002",
	"1900200", "1900201",
	"1100010", "1100011", "1100013", "1100014",
	"1100001", "1100002", "1100003", "1100012",
	"1100004", "1100005", "1100006", "1100007", "1100008", "1100009",
	"1110000", "1110001", "1110003", "1110002",
	"1120010", "1120011",
	"1130000", "1130001", "1130004", "1130002", "1130003",
	"1130005", "1130006", "1130007",
	"1140000", "1140002", "1140001",
	"1141000", "1141002", "1141001",
	"1150000", "1150001", "1150002",
	"1142000",
	"1151000", "1151001", "1151002",
	"1160000", "1170000", "1170001",
	"1151003", "1151004", "1151005",
	"1140003", "1120012", "1150003", "1110004",
	"1151006", "1151007", "1151008",
	"1180000", "1190000",
}

// deleteSeededWAFRules removes gateon's own default rules from the table.
//
// They are deleted one ID at a time rather than with an IN clause so that a
// single unexpected row cannot fail the whole migration, and so the statement
// stays parameterised on every dialect.
func deleteSeededWAFRules(db *sql.DB, dialect Dialect) error {
	query := dialect.Rebind("DELETE FROM waf_rules WHERE id = ?")
	for _, id := range seededWAFRuleIDs {
		if _, err := db.Exec(query, id); err != nil {
			return fmt.Errorf("remove seeded WAF rule %s: %w", id, err)
		}
	}
	return nil
}
