// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The open database.

use beerus::{Code, Error, Result};
use stormbreaker::dialect::Dialect;
use stormbreaker::driver::postgres::PgDb;
use stormbreaker::driver::sqlite::SqliteDb;
use stormbreaker::migrate::{self, AutoOptions};
use stormbreaker::schema::TableDef;
use stormbreaker::{Executor, Model};

use super::audit::{Floor, Line};
use super::blocks::Block;
use super::exceptions::WafException;
use super::managed::AcmeAccount;
use super::objects::Object;
use super::place::Place;
use super::rules::WafRule;
use super::threats::Threat;
use super::tokens::ApiToken;
use super::traffic::Share;
use super::trust::{InstanceCertificate, ManagedCertificate, ServiceCa};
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

/// Makes `tx` the one that writes to `table`, before it reads what it will
/// write by; whoever else does waits for its turn, and others go on reading.
///
/// SQLite lets a transaction that has only read see others write, and then
/// refuses it: begun like this it waits instead. PostgreSQL would let all of
/// them read the same, and write by it. The lock ends with the transaction,
/// and nobody waits for one that was forgotten.
pub(super) fn claim<E: Executor>(tx: &E, table: &TableDef) -> Result<()> {
    let run = |statement: &str| tx.execute(statement, &[]).map(drop).map_err(failed);
    if E::Dialect::ROW_LOCKS {
        run("SET LOCAL lock_timeout = '10s'")?;
        return run(&format!("LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE", table.name));
    }
    run(&format!("DELETE FROM {} WHERE 1 = 0", table.name))
}

impl Db {
    /// Opens the database, which brings its tables up to date. Steps that
    /// would lose data are refused.
    ///
    /// # Errors
    /// When it cannot be reached, or is not one this gateway can use.
    pub fn open(place: &Place) -> Result<Self> {
        let more = [
            WafException::TABLE,
            Threat::TABLE,
            AcmeAccount::TABLE,
            ServiceCa::TABLE,
            InstanceCertificate::TABLE,
            ManagedCertificate::TABLE,
            Share::TABLE,
        ];
        Self::with(
            place,
            &[&[User::TABLE, Object::TABLE, ApiToken::TABLE, Line::TABLE, Floor::TABLE, WafRule::TABLE, Block::TABLE], &more[..]]
                .concat(),
        )
    }

    /// Opens a database for the audit trail alone.
    ///
    /// # Errors
    /// As [`Db::open`].
    pub fn open_trail(place: &Place) -> Result<Self> {
        Self::with(place, &[Line::TABLE, Floor::TABLE])
    }

    fn with(place: &Place, tables: &[&'static TableDef]) -> Result<Self> {
        let db = Self::connect(place)?;
        on!(&db, db => migrate::auto(db, tables, AutoOptions::default().declared_only())).map_err(failed)?;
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
