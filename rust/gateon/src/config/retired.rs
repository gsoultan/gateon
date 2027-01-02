// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The variables that once set something here and no longer do, and why.
//!
//! They are told apart from a name that nobody knows, which is most likely
//! misspelt: who has set one of these is to learn what took its place, and
//! that it can go.

const MEMORY: &str = "there is no garbage collector to steer, and every store has a bound of its own; \
                      limit the service or the container instead";
const PLACES: &str = "the busiest paths and hosts of a day are kept, as many as are shown, and the rest are counted together";
const STORES: &str = "what is known of clients is in memory, with a bound of its own";
const RESETS: &str = "a client that takes its requests back before they are answered waits with its next ones, by itself";
const UNPROVEN: &str = "the connections of one address are limited by GATEON_ENTRYPOINT_MAX_CONN_PER_ADDR, \
                        and those that say nothing end after GATEON_ENTRYPOINT_HANDSHAKE_TIMEOUT";
const KERNEL: &str = "the kernel's filter is switched on in the settings";
const PROFILER: &str = "it served the profiler of the Go program; use perf on this one";

/// Why the variable called `name` does nothing, if it is one of them.
pub fn why(name: &str) -> Option<&'static str> {
    Some(match name {
        "GATEON_GOGC" | "GATEON_MEMORY_LIMIT" => MEMORY,
        "GATEON_PATH_STATS_MAX_PATHS_PER_HOST" | "GATEON_PATH_STATS_MAX_ROWS_PER_DAY" => PLACES,
        "GATEON_H2_MAX_RESETS_PER_SECOND" | "GATEON_H2_RESET_COOLOFF" => RESETS,
        "GATEON_ENTRYPOINT_MAX_UNPROVEN_PER_ADDR" | "GATEON_ENTRYPOINT_HANDSHAKE_TIMEOUT_UNDER_PRESSURE" => UNPROVEN,
        "GATEON_PHANTOM" | "GATEON_XDP_IFACE" => KERNEL,
        "GATEON_PPROF_ADDR" | "GATEON_PPROF_ALLOW_REMOTE" => PROFILER,
        "GATEON_BLOCK_LOOKUP_TIMEOUT" => "who is blocked is kept in memory; no request waits for the database to know it",
        "GATEON_DASHBOARD_AGGREGATE_INTERVAL" => {
            "the dashboard's figures are counted as requests pass, and read when somebody asks"
        }
        "GATEON_DB_SQLITE_MAX_OPEN_CONNS" => "the gateway decides how many connections to its file it needs",
        "GATEON_PER_IP_METRICS" => "a metric for each address has no bound; the dashboard lists the busiest clients",
        "GATEON_TLS_ENABLED" => "TLS is switched on at each entrypoint",
        "GATEON_TLS_CACHE_DIR" => "certificates are kept in the database and under certs in the data directory",
        "GATEON_AUDIT_ARCHIVE_MAX_DECODED_MB" => "an archive holds a limited number of entries, and reading one stops at 64 MiB",
        _ if name.starts_with("GATEON_TELEMETRY_") && name.ends_with("_CACHE_SIZE") => STORES,
        _ => return None,
    })
}
