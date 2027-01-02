// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package telemetry

// threatTimestampLayout is the datetime layout used to compare against the
// security_threats.timestamp column, which is persisted from a time.Time.
const threatTimestampLayout = "2006-01-02 15:04:05"

// Every count of threats below sums security_threats.hits rather than counting
// rows: a row stands for every repeat of a refusal folded into it (ADR 0114).

// Aggregation thresholds keep query result sets small (bounded memory, storage
// and bandwidth) when long spans are requested.
const (
	// trafficDailyAggregationThresholdDays switches traffic history from
	// half-hour buckets to a single bucket per day for longer spans.
	trafficDailyAggregationThresholdDays = 31
	// attackTrendDailyThresholdDays switches the attack trend from hourly to
	// daily buckets for longer spans.
	attackTrendDailyThresholdDays = 7
)

// SQL queries for path stats. Dialect.Rebind replaces ? with $N (Postgres) as needed.
const (
	QueryUpsertPathStatsConflict = `
	INSERT INTO path_stats (day, host, path, req_count, latency_sum_s, bytes_total, updated_at)
	VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
	ON CONFLICT(day, host, path) DO UPDATE SET
	  req_count = path_stats.req_count + excluded.req_count,
	  latency_sum_s = path_stats.latency_sum_s + excluded.latency_sum_s,
	  bytes_total = path_stats.bytes_total + excluded.bytes_total,
	  updated_at = CURRENT_TIMESTAMP;`

	// QueryPathStatsRowsOfDay seeds the path budget (pathbudget) with a day's
	// stored rows after a restart.
	QueryPathStatsRowsOfDay = "SELECT host, path FROM path_stats WHERE day = ? LIMIT ?"

	// QueryPrunePathStats deletes at most one chunk (the second argument) of
	// the rows past retention; prune repeats it until a chunk comes back short.
	QueryPrunePathStats = `DELETE FROM path_stats WHERE (day, host, path) IN
		(SELECT day, host, path FROM path_stats WHERE day < ? LIMIT ?)`

	// SQLitePragmas enables WAL mode and NORMAL synchronous for SQLite (no-op for other drivers).
	//
	// auto_vacuum is deliberately NOT set here. SQLite fixes auto_vacuum in the
	// database header the moment the file is created, and db.Open already bakes
	// journal_mode(WAL) into the connection DSN, so by the time this statement
	// runs the file exists with the default auto_vacuum=NONE and a plain
	// `PRAGMA auto_vacuum=INCREMENTAL` here is silently a no-op -- which left
	// PRAGMA incremental_vacuum (reclaimSQLDisk) reclaiming nothing and the DB
	// growing unbounded on the request path. ensureIncrementalAutoVacuum sets it
	// and, because the file already exists, runs the one VACUUM that actually
	// rewrites the header. See TestAutoVacuumIsIncremental.
	SQLitePragmas = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"

	// QueryAutoVacuum reads the database's auto_vacuum mode (0=NONE, 1=FULL,
	// 2=INCREMENTAL). The value lives in the file header, so it is the same on
	// every connection in the pool once set.
	QueryAutoVacuum = "PRAGMA auto_vacuum;"

	// QuerySetIncrementalAutoVacuum requests INCREMENTAL auto_vacuum. On a
	// database that already has pages it does not take effect until a VACUUM
	// rewrites the file, which QueryVacuum does.
	QuerySetIncrementalAutoVacuum = "PRAGMA auto_vacuum=INCREMENTAL;"

	// QueryVacuum rewrites the whole database, which is what makes a changed
	// auto_vacuum mode take effect on a non-empty file.
	QueryVacuum = "VACUUM;"

	// QueryIncrementalVacuum returns freed pages to the OS one result row per
	// page; it must be driven through a drained Query, not Exec (see
	// reclaimSQLDisk). It needs auto_vacuum=INCREMENTAL to do anything.
	QueryIncrementalVacuum = "PRAGMA incremental_vacuum;"

	// QueryWALCheckpointTruncate checkpoints the WAL and truncates it to zero.
	QueryWALCheckpointTruncate = "PRAGMA wal_checkpoint(TRUNCATE);"

	// autoVacuumIncremental is the PRAGMA auto_vacuum value for INCREMENTAL.
	autoVacuumIncremental = 2
	QueryGetPathStatsWin  = `SELECT host, path, SUM(req_count) AS rc, SUM(latency_sum_s) AS lsum, SUM(bytes_total) AS bsum
		FROM path_stats
		WHERE day >= ?
		GROUP BY host, path`

	QueryUpsertDomainStatsConflict = `
	INSERT INTO domain_stats (day, hour, domain, req_count, latency_sum_s, bytes_total, updated_at)
	VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
	ON CONFLICT(day, hour, domain) DO UPDATE SET
	  req_count = domain_stats.req_count + excluded.req_count,
	  latency_sum_s = domain_stats.latency_sum_s + excluded.latency_sum_s,
	  bytes_total = domain_stats.bytes_total + excluded.bytes_total,
	  updated_at = CURRENT_TIMESTAMP;`

	QueryPruneDomainStats = `DELETE FROM domain_stats WHERE (day, hour, domain) IN
		(SELECT day, hour, domain FROM domain_stats WHERE day < ? LIMIT ?)`

	QueryGetDomainStatsWin = `SELECT domain, SUM(req_count) AS rc, SUM(latency_sum_s) AS lsum, SUM(bytes_total) AS bsum
		FROM domain_stats
		WHERE day >= ?
		GROUP BY domain`

	QueryGetTotalTrafficToday = `SELECT SUM(req_count), SUM(bytes_total)
		FROM domain_stats
		WHERE day = ?`

	QueryGetActiveThreatsToday = `SELECT COALESCE(SUM(hits), 0) FROM security_threats
		WHERE timestamp >= ? AND action_taken NOT IN ('blocked', 'challenged', 'shunned')`

	QueryGetMitigatedThreatsToday = `SELECT COALESCE(SUM(hits), 0) FROM security_threats
		WHERE timestamp >= ? AND action_taken IN ('blocked', 'challenged', 'shunned')`

	QueryGetTotalTrafficRolling24h = `SELECT COALESCE(SUM(req_count), 0), COALESCE(SUM(bytes_total), 0)
		FROM domain_stats
		WHERE (day = ? AND hour <= ?) OR (day = ? AND hour > ?)`

	QueryGetDomainStatsRolling24h = `SELECT domain, COALESCE(SUM(req_count), 0) AS rc, COALESCE(SUM(latency_sum_s), 0) AS lsum, COALESCE(SUM(bytes_total), 0) AS bsum
		FROM domain_stats
		WHERE (day = ? AND hour <= ?) OR (day = ? AND hour > ?)
		GROUP BY domain`

	QueryGetActiveThreatsRolling24h = `SELECT COALESCE(SUM(hits), 0) FROM security_threats
		WHERE timestamp >= ? AND action_taken NOT IN ('blocked', 'challenged', 'shunned')`

	QueryGetMitigatedThreatsRolling24h = `SELECT COALESCE(SUM(hits), 0) FROM security_threats
		WHERE timestamp >= ? AND action_taken IN ('blocked', 'challenged', 'shunned')`

	// QueryGetWAFBlockCounts returns the number of persisted WAF block events
	// grouped by route. It is used at startup to restore the in-memory
	// gateon_middleware_waf_blocked_total counter so the dashboard does not
	// reset to 0 on every restart. The result set is tiny (one row per route).
	QueryGetWAFBlockCounts = `SELECT COALESCE(route_id, ''), COALESCE(SUM(hits), 0) FROM security_threats
		WHERE type = 'waf_block'
		GROUP BY route_id`

	QueryGetTrafficHistory = `SELECT day, hour, SUM(req_count), SUM(bytes_total)
		FROM domain_stats
		WHERE day >= ?
		GROUP BY day, hour
		ORDER BY day ASC, hour ASC`

	// QueryGetTrafficHistoryDaily collapses each day into a single bucket. It is
	// used for long spans (month/year) so the snapshot stays small in memory and
	// over the wire instead of returning up to 48 half-hour rows per day.
	QueryGetTrafficHistoryDaily = `SELECT day, 0 AS bucket, SUM(req_count), SUM(bytes_total)
		FROM domain_stats
		WHERE day >= ?
		GROUP BY day
		ORDER BY day ASC`

	QueryGetDomainStatsHourly = `SELECT domain, hour, req_count, latency_sum_s, bytes_total
		FROM domain_stats
		WHERE day = ? AND hour = ?`

	QueryInsertTraceConflict = `
	INSERT INTO traces (id, operation_name, service_name, duration_ms, timestamp, status, path, source_ip, fingerprint, country_code, user_agent, method, referer, request_uri, ja4, ja4h, request_headers, request_body, response_headers, response_body)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO NOTHING;`
)

// Address shuns (ip_mitigations). An operator's block has no expires_at and
// holds until released; an automatic shun lapses at expires_at and is not in
// force from then on (ADR 0031). Times are bound as UTC strings in the layout
// CURRENT_TIMESTAMP writes on SQLite (sqlUTC), so one comparison serves both
// engines.
const (
	inForceIPMitigation = `status = 'mitigated' AND (expires_at IS NULL OR expires_at > ?)`

	QueryCountInForceIPMitigations = `SELECT COUNT(*) FROM ip_mitigations WHERE ` + inForceIPMitigation

	QueryListInForceIPMitigations = `SELECT ip, status, reason, mitigated_at, unmitigated_at, updated_at, expires_at
		FROM ip_mitigations
		WHERE ` + inForceIPMitigation + `
		ORDER BY mitigated_at DESC
		LIMIT ? OFFSET ?`

	QueryReadIPShun = `SELECT status, mitigated_at, expires_at, unmitigated_at FROM ip_mitigations WHERE ip = ?`

	// QueryReadIPShunEnd and QueryReadIPShunStatus are what enforcement reads
	// (readIPShunUntil): nothing it does not need.
	QueryReadIPShunEnd    = `SELECT status, expires_at FROM ip_mitigations WHERE ip = ?`
	QueryReadIPShunStatus = `SELECT status FROM ip_mitigations WHERE ip = ?`

	// QueryMarkIPMitigated is an operator's block that holds until released: no
	// expiry, whatever the address had.
	QueryMarkIPMitigated = `INSERT INTO ip_mitigations (ip, status, reason, mitigated_at, expires_at, updated_at)
		VALUES (?, 'mitigated', ?, ?, NULL, CURRENT_TIMESTAMP)
		ON CONFLICT(ip) DO UPDATE SET status = 'mitigated', reason = excluded.reason,
			mitigated_at = excluded.mitigated_at, expires_at = NULL, updated_at = CURRENT_TIMESTAMP`

	// QueryMarkIPMitigatedFor is an operator's block that lapses at a chosen
	// expires_at (ADR 0037). Like QueryMarkIPMitigated it is an operator action
	// and overrides whatever the row held -- another block, an automatic shun, a
	// release: an operator setting a bounded block means it, so the write is
	// unconditional, not the conditional one an automatic shun uses.
	QueryMarkIPMitigatedFor = `INSERT INTO ip_mitigations (ip, status, reason, mitigated_at, expires_at, updated_at)
		VALUES (?, 'mitigated', ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(ip) DO UPDATE SET status = 'mitigated', reason = excluded.reason,
			mitigated_at = excluded.mitigated_at, expires_at = excluded.expires_at, updated_at = CURRENT_TIMESTAMP`

	// QueryBlockForHub is a block the Wardeon hub asked for (ADR 0117),
	// written unless a block somebody else set holds as long or longer (the
	// first bound time is now, the second the end asked for): what an
	// operator decided here is never shortened from there.
	QueryBlockForHub = `INSERT INTO ip_mitigations (ip, status, reason, mitigated_at, expires_at, updated_at)
		VALUES (?, 'mitigated', ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(ip) DO UPDATE SET status = 'mitigated', reason = excluded.reason,
			mitigated_at = excluded.mitigated_at, expires_at = excluded.expires_at, updated_at = CURRENT_TIMESTAMP
		WHERE NOT (ip_mitigations.status = 'mitigated'
				AND (ip_mitigations.expires_at IS NULL
					OR (ip_mitigations.expires_at > ? AND ip_mitigations.expires_at >= ?)))`

	// QueryListHubBlocks is what stands of it. The reason names the hub's
	// action, so a block an operator lifted or replaced is not among them.
	QueryListHubBlocks = `SELECT ip, reason, expires_at FROM ip_mitigations
		WHERE status = 'mitigated' AND expires_at > ? AND reason LIKE ?
		LIMIT ?`

	// QueryReleaseHubBlock ends one of them, and nothing else that took its
	// place.
	QueryReleaseHubBlock = `UPDATE ip_mitigations SET status = 'unmitigated', unmitigated_at = ?,
		expires_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE ip = ? AND status = 'mitigated' AND reason = ?`

	// QueryWriteAutoShun is an automatic shun, written only if the row does
	// not hold a shun in force (the first bound time is now) or a release
	// newer than the hold's cutoff (the second).
	QueryWriteAutoShun = `INSERT INTO ip_mitigations (ip, status, reason, mitigated_at, expires_at, updated_at)
		VALUES (?, 'mitigated', ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(ip) DO UPDATE SET status = 'mitigated', reason = excluded.reason,
			mitigated_at = excluded.mitigated_at, expires_at = excluded.expires_at, updated_at = CURRENT_TIMESTAMP
		WHERE NOT (ip_mitigations.status = 'mitigated'
				AND (ip_mitigations.expires_at IS NULL OR ip_mitigations.expires_at > ?))
			AND NOT (ip_mitigations.status = 'unmitigated' AND ip_mitigations.unmitigated_at > ?)`

	// QueryPruneSpentIPShuns deletes at most one chunk of the rows nothing
	// reads any more: an automatic or bounded shun that lapsed before the
	// first bound time, past the ladder's memory of it (autoShunMemory), and a
	// release made before the second, past its hold (ipReleaseHold). An
	// operator's block with no end is never spent.
	QueryPruneSpentIPShuns = `DELETE FROM ip_mitigations WHERE ip IN
		(SELECT ip FROM ip_mitigations
			WHERE (status = 'mitigated' AND expires_at IS NOT NULL AND expires_at < ?)
				OR (status = 'unmitigated' AND unmitigated_at < ?)
			LIMIT ?)`

	QueryReleaseIPMitigation = `UPDATE ip_mitigations SET status = 'unmitigated', unmitigated_at = ?,
		expires_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE ip = ?`
)

// Fingerprint blocks (user_mitigations). A block's key is repid.For: a client
// class, '|', and the network it is blocked on (ADR 0026). A key with no '|'
// was written before blocks were scoped and is never enforced, and a row older
// than the TTL (the bound cutoff) blocks nobody, so neither is in force.
const (
	inForceUserMitigation = `status = 'mitigated' AND fingerprint LIKE '%|%' AND updated_at > ?`

	QueryCountInForceUserMitigations = `SELECT COUNT(*) FROM user_mitigations WHERE ` + inForceUserMitigation

	QueryListInForceUserMitigations = `SELECT fingerprint, ja4h, fp_type, status, reason, category, mitigated_at, unmitigated_at, updated_at
		FROM user_mitigations
		WHERE ` + inForceUserMitigation + `
		ORDER BY mitigated_at DESC
		LIMIT ? OFFSET ?`

	// QueryInForceUserMitigationKeysOfClass finds the networks one class is
	// blocked on by the key's prefix. SUBSTR rather than LIKE: a JA4 is full of
	// '_', which LIKE reads as a wildcard.
	QueryInForceUserMitigationKeysOfClass = `SELECT DISTINCT fingerprint FROM user_mitigations
		WHERE ` + inForceUserMitigation + ` AND SUBSTR(fingerprint, 1, ?) = ?
		LIMIT ?`

	QueryPruneUserMitigations = `DELETE FROM user_mitigations WHERE (fingerprint, ja4h) IN
		(SELECT fingerprint, ja4h FROM user_mitigations WHERE updated_at < ? LIMIT ?)`
)

// The block list's read (ADR 0058): every block in force, newest first, one
// row more than the list holds so a read can tell it was cut short.
const (
	// QueryBlockListIPShuns is every address shun in force and when it ends.
	QueryBlockListIPShuns = `SELECT ip, expires_at FROM ip_mitigations
		WHERE ` + inForceIPMitigation + `
		ORDER BY mitigated_at DESC
		LIMIT ?`

	// QueryBlockListUserMitigations is every scoped key's rows inside the TTL,
	// latest first and a release first in a tie, as queryReadUserMitigated
	// orders them: a key's first row is its decision.
	QueryBlockListUserMitigations = `SELECT fingerprint, status, updated_at FROM user_mitigations
		WHERE fingerprint LIKE '%|%' AND updated_at > ?
		ORDER BY updated_at DESC, CASE status WHEN 'unmitigated' THEN 0 ELSE 1 END
		LIMIT ?`
)
