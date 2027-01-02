// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a gateway that starts after an upgrade owes to the program that
//! installed it: word that it is there, and of what it did to its databases,
//! which decides whether the release before can come back.

use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use beerus::{Level, Result};

use super::control::Control;
use crate::config::Env;
use crate::data::copy::{copy_aside, place_of_copy, put_back};
use crate::data::folder::{Folder, PRIVATE};
use crate::data::{Care, Db, Place};
use crate::domain::upgrade::{Awaited, CHANGES, Changed, Changes, Phase, READY, Ready, SPOOL, STATUS, is_same};

/// What is known of the upgrade that led to this start.
#[derive(Debug, Default)]
pub(super) struct Arrival {
    /// What was done to the databases.
    changes: Mutex<Vec<Changed>>,
    /// Whether the program that is root was told, or does not wait.
    is_over: std::sync::atomic::AtomicBool,
}

fn awaited(env: &Env) -> Option<Awaited> {
    let state = Folder::open(&env.updates.state).ok()?;
    state.facts::<Awaited>(STATUS).ok().filter(|one| one.nonce_of(&env.updates.running).is_some())
}

fn spool(data: &Path) -> std::io::Result<Folder> {
    Folder::open(data)?.make(SPOOL)
}

/// Puts back the copies of the databases that a release which is now gone has
/// changed, where the program that is root says so. It is done before
/// anybody opens one. Answers which.
///
/// Both have to say so: what that program writes the gateway cannot, and
/// which databases it is about only the gateway that went knew. What was left
/// by a rollback long over orders nothing.
///
/// # Errors
/// When one cannot be put back. Nobody can run on what there is then.
pub fn restore(env: &Env) -> Result<Vec<String>> {
    let Some(ordered) = awaited(env).filter(|one| one.phase == Phase::RollingBack && one.restore_database == Some(true)) else {
        return Ok(Vec::new());
    };
    let spool = spool(&env.data_dir)?;
    let changes = match spool.facts::<Changes>(CHANGES) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        changes => changes?,
    };
    if !is_same(&changes.version, &ordered.target) {
        return Ok(Vec::new());
    }
    let mut back = Vec::new();
    for run in changes.runs.iter().filter(|run| run.is_restorable()) {
        put_back(run.database.as_ref(), run.backup.as_ref())?;
        back.push(run.database.clone());
    }
    spool.remove(CHANGES)?;
    Ok(back)
}

impl Control {
    /// Tells the program that is root that this gateway is there, if it waits
    /// for it and that is so. Answers whether it was told now.
    ///
    /// # Errors
    /// When it cannot be told. Then the release before comes back.
    pub fn tell_arrival(&self) -> Result<bool> {
        use std::sync::atomic::Ordering::Relaxed;
        if self.renewal.arrival.is_over.load(Relaxed) {
            return Ok(false);
        }
        let Some(awaited) = awaited(&self.env) else {
            self.renewal.arrival.is_over.store(true, Relaxed);
            return Ok(false);
        };
        let is_there = self.why_degraded().is_none() && self.doors().iter().all(|door| self.is_settled(&door.id));
        if !is_there {
            return Ok(false);
        }
        let running = &self.env.updates.running;
        let ready = Ready { version: running.clone(), nonce: awaited.nonce_of(running).unwrap_or_default().to_owned() };
        spool(&self.env.data_dir)?.put_facts(READY, &ready, PRIVATE)?;
        self.renewal.arrival.is_over.store(true, Relaxed);
        Ok(true)
    }

    /// Keeps the record of what was done to the databases.
    fn record_changes(&self, change: impl FnOnce(&mut Vec<Changed>)) {
        let mut runs = self.renewal.arrival.changes.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut runs);
        let updates = &self.env.updates;
        let changes =
            Changes { version: updates.running.clone(), compatible_with: updates.compatible_with.clone(), runs: runs.clone() };
        if let Err(e) = spool(&self.env.data_dir).and_then(|spool| spool.put_facts(CHANGES, &changes, PRIVATE)) {
            self.log(Level::Warn, "that a database is changed cannot be written down for the upgrade", &[("err", &e)]);
        }
    }
}

fn file(place: &Place) -> String {
    match place {
        Place::Sqlite(path) => path.to_string_lossy().into_owned(),
        Place::Postgres(_) => String::new(),
    }
}

/// A database that is in use is copied before it is changed.
impl Care for Control {
    fn before(&self, db: &Db, place: &Place) -> Result<()> {
        let copy = if self.env.updates.keeps_copies { Some(place_of_copy(db, place, &self.env.data_dir)?) } else { None };
        let backup = copy.as_ref().map(|copy| copy.to_string_lossy().into_owned()).unwrap_or_default();
        let begun = Changed { dialect: place.driver().into(), database: file(place), backup, done: false };
        // Said before the copy is made, which can take long.
        self.record_changes(|runs| {
            runs.retain(|run| run.dialect != begun.dialect || run.database != begun.database);
            runs.push(begun.clone());
        });
        let Some(copy) = copy else { return Ok(()) };
        let Err(e) = copy_aside(db, place, &copy, &self.env.path) else {
            self.log(Level::Info, "the database was copied before it is changed", &[("copy", &copy.display())]);
            return Ok(());
        };
        // Where the release before is at hand, it comes back to a database
        // that nobody has touched. Where it is not, a program that is
        // missing on the host must not be what keeps the gateway down.
        let has_way_back = awaited(&self.env).is_some_and(|one| one.phase == Phase::Restarting);
        if matches!(place, Place::Postgres(_)) && !has_way_back {
            self.record_changes(|runs| runs.iter_mut().filter(|run| **run == begun).for_each(|run| run.backup.clear()));
            self.log(Level::Warn, "the database is changed without a copy of it", &[("err", &e)]);
            return Ok(());
        }
        self.record_changes(|runs| runs.retain(|run| *run != begun));
        Err(e)
    }

    fn after(&self, place: &Place) {
        let database = file(place);
        self.record_changes(|runs| {
            runs.iter_mut()
                .filter(|run| run.dialect == place.driver() && run.database == database)
                .for_each(|run| run.done = true);
        });
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use stormbreaker::Executor;

    use super::*;
    use crate::domain::upgrade::Upgrade;
    use crate::scratch;
    use crate::usecase::first_run_tests::{KEY, env};

    const NEW: &str = "1.1.0";

    /// A gateway of this release, with a database of its own.
    fn set_up(dir: &Path, running: &str, place: &Place) -> Result<Env> {
        let url = match place {
            Place::Sqlite(path) => path.to_string_lossy().into_owned(),
            Place::Postgres(url) => url.clone(),
        };
        let settings = format!(r#"{{"auth": {{"paseto_secret": "{KEY}", "database_url": {url:?}}}}}"#);
        fs::write(dir.join("global.json"), settings)?;
        let mut env = env(dir)?;
        fs::create_dir_all(dir.join("state"))?;
        env.updates.state = dir.join("state");
        env.updates.running = running.into();
        env.updates.compatible_with = "1.0.0".into();
        Ok(env)
    }

    fn waits(env: &Env, phase: Phase, expect: &str, restore: bool) -> Result<()> {
        let mut now = Upgrade::begun(phase, NEW, "1.0.0", 1);
        (now.expect, now.nonce, now.restore_database) = (Some(expect.into()), Some("ab".into()), restore);
        Ok(Folder::open(&env.updates.state)?.put_facts(STATUS, &now, PRIVATE)?)
    }

    fn run(place: &Place, statement: &str) -> Result<()> {
        match Db::connect(place)? {
            Db::Sqlite(db) => db.execute(statement, &[]),
            Db::Postgres(db) => db.execute(statement, &[]),
        }
        .map(drop)
        .map_err(beerus::Error::internal)
    }

    fn changes(env: &Env) -> Option<Changes> {
        spool(&env.data_dir).and_then(|spool| spool.facts(CHANGES)).ok()
    }

    #[test]
    fn a_gateway_that_is_waited_for_says_once_that_it_is_there() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let env = set_up(dir.path(), NEW, &Place::Sqlite(dir.path().join("gateon.db")))?;
        let said = || spool(dir.path()).and_then(|spool| spool.facts::<Ready>(READY)).ok();
        // Nobody waits; or for another.
        assert!(!Control::open(env.clone())?.tell_arrival()? && said().is_none());
        waits(&env, Phase::RollingBack, "1.0.0", false)?;
        assert!(!Control::open(env.clone())?.tell_arrival()? && said().is_none());
        waits(&env, Phase::Restarting, NEW, false)?;
        let control: Arc<Control> = Control::open(env.clone())?;
        control.stand(super::super::control::Standing::Down("it is broken".into()));
        assert!(!control.tell_arrival()? && said().is_none());
        let control = Control::open(env)?;
        assert!(control.tell_arrival()? && !control.tell_arrival()?);
        assert_eq!(said(), Some(Ready { version: NEW.into(), nonce: "ab".into() }));
        Ok(())
    }

    #[test]
    fn a_database_is_copied_and_comes_back_where_that_is_ordered() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let place = Place::Sqlite(dir.path().join("gateon.db"));
        let new = set_up(dir.path(), NEW, &place)?;
        Control::open(new.clone())?;
        assert!(changes(&new).is_none(), "nothing was there to be changed");
        run(&place, "DROP TABLE waf_exceptions")?;
        run(&place, "CREATE TABLE mark (n INTEGER)")?;
        assert!(Control::open(new.clone())?.why_degraded().is_none());
        let said = changes(&new);
        let good = |said: &Changes| said.version == NEW && said.can_be_undone() && said.runs.iter().all(|run| run.done);
        assert!(said.as_ref().is_some_and(|said| said.runs.len() == 1 && good(said)), "{said:?}");
        run(&place, "DROP TABLE mark")?;
        let old = set_up(dir.path(), "1.0.0", &place)?;
        for (phase, expect, restore_it) in [
            (Phase::RollingBack, "1.0.0", false),
            (Phase::RolledBack, "1.0.0", true),
            (Phase::Restarting, "1.0.0", true),
            (Phase::RollingBack, NEW, true),
        ] {
            waits(&old, phase, expect, restore_it)?;
            assert!(restore(&old)?.is_empty(), "{phase:?}");
        }
        assert!(run(&place, "SELECT * FROM mark").is_err());
        waits(&old, Phase::RollingBack, "1.0.0", true)?;
        assert_eq!(restore(&old)?.len(), 1);
        // It is as it was, and is not put back again.
        assert!(run(&place, "SELECT * FROM mark").is_ok() && run(&place, "SELECT * FROM waf_exceptions").is_err());
        assert!(restore(&old)?.is_empty());
        Ok(())
    }

    #[test]
    fn a_server_without_a_dump_is_changed_only_where_nobody_waits() -> Result<()> {
        let dir = scratch::Dir::new()?;
        for place in scratch::databases(dir.path())?.into_iter().filter(|place| matches!(place, Place::Postgres(_))) {
            let mut env = set_up(dir.path(), NEW, &place)?;
            env.path = dir.path().into();
            Control::open(env.clone())?;
            run(&place, "DROP TABLE waf_exceptions")?;
            waits(&env, Phase::Restarting, NEW, false)?;
            assert!(Control::open(env.clone())?.why_degraded().is_some());
            assert!(run(&place, "SELECT * FROM waf_exceptions").is_err());
            assert!(changes(&env).is_some_and(|said| said.runs.is_empty()));
            fs::remove_file(env.updates.state.join(STATUS))?;
            assert!(Control::open(env.clone())?.why_degraded().is_none());
            let said = changes(&env);
            assert!(said.is_some_and(|said| !said.can_be_undone() && said.runs.iter().all(|run| run.done)));
        }
        Ok(())
    }

    #[test]
    fn a_copy_that_cannot_be_made_leaves_the_database_as_it_is() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let place = Place::Sqlite(dir.path().join("gateon.db"));
        let mut env = set_up(dir.path(), NEW, &place)?;
        Control::open(env.clone())?;
        run(&place, "DROP TABLE waf_exceptions")?;
        fs::create_dir(dir.path().join("gateon.db.pre-upgrade.bak"))?;
        assert!(Control::open(env.clone())?.why_degraded().is_some());
        assert!(run(&place, "SELECT * FROM waf_exceptions").is_err());
        assert!(changes(&env).is_some_and(|said| said.runs.is_empty()));
        env.updates.keeps_copies = false;
        assert!(Control::open(env.clone())?.why_degraded().is_none());
        assert!(changes(&env).is_some_and(|said| !said.can_be_undone()));
        Ok(())
    }
}
