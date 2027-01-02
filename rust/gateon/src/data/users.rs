// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Accounts.

use std::sync::{Mutex, PoisonError};

use beerus::{Code, Error, Result};
use stormbreaker::prelude::*;
use stormbreaker::{Assign, sql};

use super::db::{Db, claim, failed, on};
use crate::domain::{fail, role};

/// The longest list one call answers.
const MOST_LISTED: u32 = 1_000;

/// An account.
#[derive(Model, Clone, Debug, Default, PartialEq)]
#[storm(table = "users")]
pub struct User {
    /// Names it for as long as it exists.
    #[storm(primary_key)]
    pub id: String,
    /// What is typed to sign in.
    #[storm(unique)]
    pub username: String,
    /// bcrypt's hash.
    pub password: String,
    /// One of the roles.
    pub role: String,
    /// Unix seconds.
    pub created_at: i64,
    /// Wrong codes, and wrong passwords given inside a session, in a row.
    #[storm(default = "0")]
    pub failed_attempts: i32,
    /// Unix seconds.
    #[storm(default = "0")]
    pub locked_until: i64,
    /// A code from an authenticator completed its enrolment.
    #[storm(default = "false")]
    pub two_factor_enabled: bool,
    /// Sealed under the session key.
    pub two_factor_secret: String,
    /// Hashes, separated by commas.
    pub recovery_codes: String,
    /// The last time step whose code was accepted: each is accepted once.
    #[storm(default = "0")]
    pub two_factor_last_step: i64,
    /// An administrator asked it to enrol again.
    #[storm(default = "false")]
    pub two_factor_pending: bool,
    /// Cannot sign in.
    #[storm(default = "false")]
    pub disabled: bool,
    /// Raised to end every session.
    #[storm(default = "0")]
    pub session_epoch: i64,
    /// The networks it has signed in from, separated by commas, latest first.
    pub login_sources: String,
}

/// Some of the accounts, and how many there are.
#[derive(Clone, Debug, Default)]
pub struct Page {
    /// This page.
    pub users: Vec<User>,
    /// On every page.
    pub total: i64,
}

/// The accounts of one gateway.
#[derive(Debug)]
pub struct Users {
    db: Db,
    /// Changes that may leave no administrator are made one at a time.
    changing: Mutex<()>,
}

/// A change to an account.
enum Change {
    Set(Vec<Assign<User>>),
    Delete,
}

fn saved(e: stormbreaker::Error) -> Error {
    match e {
        stormbreaker::Error::Constraint(_) => Error::new(Code::CONFLICT, "that username is already taken"),
        e => failed(e),
    }
}

/// No administrator would be left.
fn last_administrator() -> Error {
    Error::new(Code::CONFLICT, "this is the last administrator: make another account an administrator first")
}

impl Users {
    /// The accounts in `db`.
    pub fn new(db: Db) -> Self {
        Self { db, changing: Mutex::new(()) }
    }

    /// Whether there is an account at all.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn is_empty(&self) -> Result<bool> {
        on!(&self.db, db => User::query().exists(db)).map(|found| !found).map_err(failed)
    }

    /// An account by its id.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn by_id(&self, id: &str) -> Result<Option<User>> {
        on!(&self.db, db => User::query().filter(User::ID.eq(id)).first(db)).map_err(failed)
    }

    /// An account by its name.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn by_name(&self, username: &str) -> Result<Option<User>> {
        on!(&self.db, db => User::query().filter(User::USERNAME.eq(username)).first(db)).map_err(failed)
    }

    /// The accounts whose name contains `search`, by name, at most
    /// [`MOST_LISTED`] at a time.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn list(&self, page: u32, size: u32, search: &str) -> Result<Page> {
        let size = if size == 0 { MOST_LISTED } else { size.min(MOST_LISTED) };
        let literal = search.to_lowercase().replace('!', "!!").replace('%', "!%").replace('_', "!_");
        let pattern = format!("%{literal}%");
        let count = sql!("SELECT COUNT(*) FROM users WHERE LOWER(username) LIKE {} ESCAPE '!'", pattern.clone());
        let found = sql!(
            "SELECT id FROM users WHERE LOWER(username) LIKE {} ESCAPE '!' ORDER BY username LIMIT {} OFFSET {}",
            pattern,
            i64::from(size),
            i64::from(page) * i64::from(size)
        );
        on!(&self.db, db => {
            let total = count.query_as::<(i64,), _>(db).map_err(failed)?.first().map_or(0, |(n,)| *n);
            let ids = found.query_as::<(String,), _>(db).map_err(failed)?.into_iter().map(|(id,)| id);
            let users = User::query().filter(User::ID.is_in(ids)).order_by(User::USERNAME.asc()).all(db).map_err(failed)?;
            Ok(Page { users, total })
        })
    }

    /// Adds an account.
    ///
    /// # Errors
    /// [`Code::CONFLICT`] when the name is taken.
    pub fn add(&self, user: &mut User) -> Result<()> {
        on!(&self.db, db => user.insert(db)).map_err(saved)
    }

    /// Changes an account; false when there is none.
    ///
    /// # Errors
    /// [`Code::CONFLICT`] when a new name is taken.
    pub fn set(&self, id: &str, changes: Vec<Assign<User>>) -> Result<bool> {
        on!(&self.db, db => User::query().filter(User::ID.eq(id)).update(db, changes)).map(|n| n > 0).map_err(saved)
    }

    /// Changes what an account is and may do; false when there is none.
    ///
    /// # Errors
    /// [`Code::CONFLICT`] when a new name is taken, or when nobody who may
    /// manage accounts would be left.
    pub fn set_standing(&self, id: &str, role: &str, disabled: bool, mut changes: Vec<Assign<User>>) -> Result<bool> {
        changes.extend([User::ROLE.set(role), User::DISABLED.set(disabled)]);
        self.change(id, Change::Set(changes), role == role::ADMIN && !disabled)
    }

    /// Removes an account; false when there was none.
    ///
    /// # Errors
    /// [`Code::CONFLICT`] when it is the last administrator.
    pub fn delete(&self, id: &str) -> Result<bool> {
        self.change(id, Change::Delete, false)
    }

    fn change(&self, id: &str, change: Change, stays_administrator: bool) -> Result<bool> {
        let _one_at_a_time = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        on!(&self.db, db => {
            let tx = db.begin().map_err(failed)?;
            claim(&tx, User::TABLE)?;
            if !stays_administrator {
                let mut administrators = User::query().filter(User::ROLE.eq(role::ADMIN).and(User::DISABLED.eq(false)));
                // Another gateway on the same database waits here. SQLite has
                // one writer at a time and no such lock.
                if matches!(self.db, Db::Postgres(_)) {
                    administrators = administrators.for_update();
                }
                let administrators = administrators.all(&tx).map_err(failed)?;
                if administrators.iter().any(|u| u.id == id) && administrators.len() == 1 {
                    return Err(last_administrator());
                }
            }
            let this = User::query().filter(User::ID.eq(id));
            let changed = match change {
                Change::Set(changes) => this.update(&tx, changes).map_err(saved)?,
                Change::Delete => this.delete(&tx).map_err(failed)?,
            };
            tx.commit().map_err(saved)?;
            Ok(changed > 0)
        })
    }

    /// Counts an attempt at a secret before it is checked, and locks the
    /// account with the fifth in a row. Counted first, attempts sent together
    /// cannot all be let in on the count of the first.
    ///
    /// # Errors
    /// [`fail::LOCKED`] when the account is locked already.
    pub fn charge(&self, id: &str, now: i64, until: i64) -> Result<()> {
        let statement = sql!(
            "UPDATE users SET locked_until = CASE WHEN failed_attempts >= 4 THEN {} ELSE locked_until END, \
             failed_attempts = CASE WHEN failed_attempts >= 4 THEN 0 ELSE failed_attempts + 1 END \
             WHERE id = {} AND locked_until <= {}",
            until,
            id,
            now
        );
        match on!(&self.db, db => statement.execute(db)).map_err(failed)? {
            0 => Err(fail::locked()),
            _ => Ok(()),
        }
    }

    /// Forgets the attempts of an account that got it right.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn absolve(&self, id: &str) -> Result<()> {
        self.set(id, vec![User::FAILED_ATTEMPTS.set(0), User::LOCKED_UNTIL.set(0)]).map(drop)
    }

    /// Spends the code of one time step; false when it, or a later one, was
    /// spent before.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn spend_step(&self, id: &str, step: i64) -> Result<bool> {
        let unspent = User::ID.eq(id).and(User::TWO_FACTOR_LAST_STEP.lt(step));
        let changes = vec![User::TWO_FACTOR_LAST_STEP.set(step)];
        on!(&self.db, db => User::query().filter(unspent).update(db, changes)).map(|n| n == 1).map_err(failed)
    }

    /// Replaces the recovery codes, if nobody did meanwhile: a code is used
    /// once, whoever is first.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn spend_recovery_code(&self, user: &User, left: &str) -> Result<bool> {
        let unspent = User::ID.eq(user.id.as_str()).and(User::RECOVERY_CODES.eq(user.recovery_codes.as_str()));
        let changes = vec![User::RECOVERY_CODES.set(left)];
        on!(&self.db, db => User::query().filter(unspent).update(db, changes)).map(|n| n == 1).map_err(failed)
    }

    /// Ends every session of an account.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn end_sessions(&self, id: &str) -> Result<()> {
        let statement = sql!("UPDATE users SET session_epoch = session_epoch + 1 WHERE id = {}", id);
        on!(&self.db, db => statement.execute(db)).map(drop).map_err(failed)
    }

    /// Ends every session of everybody, and says how many accounts that is.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn end_all_sessions(&self) -> Result<u64> {
        let statement = sql!("UPDATE users SET session_epoch = session_epoch + 1");
        on!(&self.db, db => statement.execute(db)).map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch;

    fn user(id: &str, role: &str) -> User {
        User { id: id.into(), username: format!("name-{id}"), role: role.into(), ..User::default() }
    }

    fn each(check: impl Fn(&Users) -> Result<()>) -> Result<()> {
        let dir = scratch::Dir::new()?;
        for place in scratch::databases(dir.path())? {
            let users = Users::new(Db::open(&place, &())?);
            check(&users).map_err(|e| Error::internal_msg(format!("{place:?}: {e}")))?;
        }
        Ok(())
    }

    #[test]
    fn the_last_administrator_stays() -> Result<()> {
        each(|users| {
            for (id, role) in [("a", role::ADMIN), ("b", role::ADMIN), ("v", role::VIEWER)] {
                users.add(&mut user(id, role))?;
            }
            assert!(users.set_standing("b", role::ADMIN, true, Vec::new())?);
            for refused in [
                users.delete("a"),
                users.set_standing("a", role::ADMIN, true, Vec::new()),
                users.set_standing("a", role::VIEWER, false, Vec::new()),
            ] {
                assert!(refused.is_err_and(|e| e.code == Code::CONFLICT));
            }
            assert!(users.by_id("a")?.is_some_and(|a| a.role == role::ADMIN && !a.disabled));
            assert!(users.set_standing("a", role::ADMIN, false, vec![User::USERNAME.set("renamed")])?);
            assert!(users.set_standing("b", role::ADMIN, false, Vec::new())?);
            assert!(users.delete("a")? && users.delete("v")? && !users.delete("v")?);
            assert!(users.delete("b").is_err());
            Ok(())
        })
    }

    #[test]
    fn a_name_is_taken_once_and_found_literally() -> Result<()> {
        each(|users| {
            assert!(users.is_empty()?);
            users.add(&mut User { username: "50%_off".into(), ..user("1", role::VIEWER) })?;
            users.add(&mut User { username: "ann".into(), ..user("2", role::VIEWER) })?;
            assert!(!users.is_empty()?);
            let again = users.add(&mut User { username: "ann".into(), ..user("3", role::VIEWER) });
            assert!(again.is_err_and(|e| e.code == Code::CONFLICT));
            assert!(users.set("1", vec![User::USERNAME.set("ann")]).is_err_and(|e| e.code == Code::CONFLICT));
            for (search, found) in [("", 2), ("%", 1), ("_", 1), ("NN", 1), ("!", 0), ("\\", 0)] {
                assert_eq!(users.list(0, 0, search)?.total, found, "{search}");
            }
            let second = users.list(1, 1, "")?;
            assert_eq!((second.total, second.users.iter().map(|u| u.username.as_str()).collect::<Vec<_>>()), (2, vec!["ann"]));
            Ok(())
        })
    }

    #[test]
    fn five_attempts_lock_and_a_right_one_absolves() -> Result<()> {
        each(|users| {
            users.add(&mut user("1", role::VIEWER))?;
            for _ in 0..4 {
                users.charge("1", 1_000, 1_900)?;
            }
            users.absolve("1")?;
            for _ in 0..5 {
                users.charge("1", 1_000, 1_900)?;
            }
            assert!(users.charge("1", 1_000, 1_900).is_err_and(|e| e.code == *fail::LOCKED));
            users.charge("1", 1_900, 2_800)?;
            Ok(())
        })
    }

    #[test]
    fn a_code_is_spent_once() -> Result<()> {
        each(|users| {
            users.add(&mut User { recovery_codes: "a,b".into(), ..user("1", role::VIEWER) })?;
            assert!(users.spend_step("1", 10)? && !users.spend_step("1", 10)? && !users.spend_step("1", 9)?);
            assert!(users.spend_step("1", 11)?);
            let held = users.by_id("1")?.unwrap_or_default();
            assert!(users.spend_recovery_code(&held, "b")? && !users.spend_recovery_code(&held, "a")?);
            users.end_sessions("1")?;
            assert_eq!(users.by_id("1")?.map(|u| (u.session_epoch, u.recovery_codes)), Some((1, "b".into())));
            Ok(())
        })
    }
}
