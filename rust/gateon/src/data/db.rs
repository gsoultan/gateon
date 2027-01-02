// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The open database.

use beerus::{Code, Error, Result};
use stormbreaker::dialect::Dialect;
use stormbreaker::driver::postgres::PgDb;
use stormbreaker::driver::sqlite::SqliteDb;
use stormbreaker::migrate::{self, AutoOptions, ChangeKind, Introspect, Plan};
use stormbreaker::schema::TableDef;
use stormbreaker::{Executor, Model};

use super::audit::{Floor, Line};
use super::blocks::{Block, Former};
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

/// Who sees to a database that was in use before, and that a newer gateway is
/// about to change.
pub trait Care {
    /// It is about to be changed. Refused, it stays as it is, and closed.
    ///
    /// # Errors
    /// When it must not be.
    fn before(&self, db: &Db, place: &Place) -> Result<()>;
    /// It was changed.
    fn after(&self, place: &Place);
}

/// Nobody, for a database that holds nothing yet.
impl Care for () {
    fn before(&self, _: &Db, _: &Place) -> Result<()> {
        Ok(())
    }

    fn after(&self, _: &Place) {}
}

/// What there is to do for a database to have these tables.
///
/// What a later release added is no work: it was here before, and the
/// release before it, which this one may be, has to run on what it left. Were
/// it refused, nobody could sign in after a rollback. So a column is passed
/// over that can be left out, and an index that forbids nothing.
fn to_do<E: Executor>(db: &E, tables: &[&'static TableDef]) -> stormbreaker::Result<Plan>
where
    E::Dialect: Introspect,
{
    let want: Vec<_> = tables.iter().map(|table| table.to_table()).collect();
    let mut have = <E::Dialect as Introspect>::tables(db)?;
    for there in &mut have {
        let Some(table) = want.iter().find(|table| table.name == there.name) else { continue };
        let is_known = |name: &str| table.columns.iter().any(|c| c.name == name || c.renamed_from.as_deref() == Some(name));
        there.columns.retain(|column| is_known(&column.name) || !(column.nullable || column.default.is_some()));
        there.indexes.retain(|index| index.unique || table.indexes.iter().any(|known| known.name == index.name));
    }
    Ok(migrate::diff::<E::Dialect>(&want, &have, true))
}

impl Db {
    /// Opens the database, which brings its tables up to date. Steps that
    /// would lose data are refused.
    ///
    /// # Errors
    /// When it cannot be reached, or is not one this gateway can use.
    pub fn open(place: &Place, care: &dyn Care) -> Result<Self> {
        let more = [
            WafException::TABLE,
            Former::TABLE,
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
            care,
        )
    }

    /// Opens a database for the audit trail alone.
    ///
    /// # Errors
    /// As [`Db::open`].
    pub fn open_trail(place: &Place, care: &dyn Care) -> Result<Self> {
        Self::with(place, &[Line::TABLE, Floor::TABLE], care)
    }

    fn with(place: &Place, tables: &[&'static TableDef], care: &dyn Care) -> Result<Self> {
        let db = Self::connect(place)?;
        let plan = on!(&db, db => to_do(db, tables)).map_err(failed)?;
        if plan.is_empty() {
            return Ok(db);
        }
        let made = plan.changes.iter().filter(|change| change.kind == ChangeKind::CreateTable).count();
        let was_used = made < tables.len();
        if was_used {
            care.before(&db, place)?;
        }
        on!(&db, db => migrate::auto(db, tables, AutoOptions::default().declared_only())).map_err(failed)?;
        if was_used {
            care.after(place);
        }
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::data::Users;
    use crate::scratch;

    #[derive(Default)]
    struct Seen(RefCell<Vec<&'static str>>, bool);

    impl Care for Seen {
        fn before(&self, _: &Db, _: &Place) -> Result<()> {
            self.0.borrow_mut().push("before");
            if self.1 { Err(Error::new(Code::CONFLICT, "no")) } else { Ok(()) }
        }

        fn after(&self, _: &Place) {
            self.0.borrow_mut().push("after");
        }
    }

    fn run(db: &Db, statement: &str) -> Result<()> {
        on!(db, db => db.execute(statement, &[])).map(drop).map_err(failed)
    }

    #[test]
    fn a_database_in_use_is_seen_to_before_it_changes() -> Result<()> {
        let dir = scratch::Dir::new()?;
        for place in scratch::databases(dir.path())? {
            // Nobody has anything in a new one, nor in one that is as it was.
            let care = Seen::default();
            let db = Db::open(&place, &care)?;
            Db::open(&place, &care)?;
            assert!(care.0.borrow().is_empty());
            run(&db, "DROP TABLE waf_exceptions")?;
            let refusing = Seen(RefCell::default(), true);
            assert!(Db::open(&place, &refusing).is_err_and(|e| e.code == Code::CONFLICT));
            assert!(run(&db, "SELECT * FROM waf_exceptions").is_err(), "{place}: it was changed all the same");
            Db::open(&place, &care)?;
            assert_eq!(*care.0.borrow(), ["before", "after"]);
        }
        Ok(())
    }

    #[test]
    fn what_a_later_release_added_keeps_nobody_out() -> Result<()> {
        let dir = scratch::Dir::new()?;
        for place in scratch::databases(dir.path())? {
            let db = Db::open(&place, &())?;
            for later in [
                "CREATE TABLE of_later (id TEXT PRIMARY KEY)",
                "ALTER TABLE users ADD COLUMN of_later TEXT NOT NULL DEFAULT ''",
                "CREATE INDEX of_later_too ON users (of_later)",
            ] {
                run(&db, later)?;
                let care = Seen::default();
                let users = Users::new(Db::open(&place, &care)?);
                assert!(users.list(0, 10, "").is_ok() && care.0.borrow().is_empty(), "{place}: {later}");
            }
            // And nothing of it is gone.
            run(&db, "SELECT of_later FROM users")?;
            // What nobody could write without is not passed over.
            run(&db, "CREATE UNIQUE INDEX of_later_alone ON users (role)")?;
            assert!(Db::open(&place, &()).is_err(), "{place}");
        }
        Ok(())
    }
}
