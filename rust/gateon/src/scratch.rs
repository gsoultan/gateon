// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the tests work on, removed when they end.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use beerus::{Error, Result};

use crate::data::Place;

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A directory of its own.
pub struct Dir(PathBuf);

impl Dir {
    /// Creates it.
    pub fn new() -> Result<Self> {
        let name = format!("gateon-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }

    /// Where it is.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A Redis, and a cluster of them, as the settings name them: what is at
/// `GATEON_TEST_REDIS` and `GATEON_TEST_REDIS_CLUSTER`. A developer without
/// one tests what happens when there is none; CI without one fails.
pub fn redis() -> Result<Vec<String>> {
    let named = ["GATEON_TEST_REDIS", "GATEON_TEST_REDIS_CLUSTER"].map(std::env::var);
    match named {
        [Ok(one), Ok(many)] => Ok(vec![one, format!("{many},{many}")]),
        _ if std::env::var_os("CI").is_some() => Err(Error::internal_msg(
            "GATEON_TEST_REDIS and GATEON_TEST_REDIS_CLUSTER are not both set, so Redis would go untested",
        )),
        _ => Ok(Vec::new()),
    }
}

/// An empty database of each engine.
///
/// PostgreSQL's is a new schema on the server `GATEON_TEST_POSTGRES_URL`
/// names. A developer without one tests SQLite; CI without one fails.
pub fn databases(dir: &Path) -> Result<Vec<Place>> {
    use stormbreaker::Executor;
    let mut places = vec![Place::Sqlite(dir.join("gateon.db"))];
    match std::env::var("GATEON_TEST_POSTGRES_URL") {
        Ok(url) => {
            let schema = format!("gateon_{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
            let server = stormbreaker::driver::postgres::PgDb::connect(&url).map_err(Error::internal)?;
            server.execute(&format!("CREATE SCHEMA {schema}"), &[]).map_err(Error::internal)?;
            let join = if url.contains('?') { '&' } else { '?' };
            places.push(Place::Postgres(format!("{url}{join}options=-csearch_path%3D{schema}")));
        }
        Err(_) if std::env::var_os("CI").is_some() => {
            return Err(Error::internal_msg("GATEON_TEST_POSTGRES_URL is not set, so PostgreSQL would go untested"));
        }
        Err(_) => {}
    }
    Ok(places)
}
