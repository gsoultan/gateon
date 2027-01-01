// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The open database.

use beerus::{Code, Error, Result};
use stormbreaker::driver::postgres::PgDb;
use stormbreaker::driver::sqlite::SqliteDb;
use stormbreaker::migrate::{self, AutoOptions};
use stormbreaker::{Executor, Model};

use super::objects::Object;
use super::place::Place;
use super::users::User;

/// A pool of connections to either engine.
#[derive(Clone, Debug)]
pub enum Db {
    /// SQLite.
    Sqlite(SqliteDb),
    /// PostgreSQL.
    Postgres(PgDb),
}

/// Runs the same typed query on whichever engine is open.
macro_rules! on {
    ($db:expr, $inner:ident => $run:expr) => {
        match $db {
            $crate::data::Db::Sqlite($inner) => $run,
            $crate::data::Db::Postgres($inner) => $run,
        }
    };
}
pub(super) use on;

/// A failure of the database, whose text is for the log alone.
pub(super) fn failed(e: stormbreaker::Error) -> Error {
    Error::new(Code::UNAVAILABLE, "the gateway could not read or write its database; try again shortly").with_cause(e)
}

impl Db {
    /// Opens the database, which brings its tables up to date. Steps that
    /// would lose data are refused.
    ///
    /// # Errors
    /// When it cannot be reached, or is not one this gateway can use.
    pub fn open(place: &Place) -> Result<Self> {
        let db = Self::connect(place)?;
        on!(&db, db => migrate::auto(db, &[User::TABLE, Object::TABLE], AutoOptions::default().declared_only()))
            .map_err(failed)?;
        Ok(db)
    }

    /// Opens it and looks no further.
    ///
    /// # Errors
    /// When it cannot be reached.
    pub fn connect(place: &Place) -> Result<Self> {
        match place {
            Place::Postgres(url) => PgDb::connect(url).map(Self::Postgres).map_err(failed),
            Place::Sqlite(path) => {
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                let db = SqliteDb::connect(&path.to_string_lossy()).map_err(failed)?;
                keep_private(path)?;
                // Readers go on while one writes.
                db.query("PRAGMA journal_mode = WAL", &[]).map_err(failed)?;
                Ok(Self::Sqlite(db))
            }
        }
    }
}

/// The file holds password hashes: only the gateway's own account reads it.
fn keep_private(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
