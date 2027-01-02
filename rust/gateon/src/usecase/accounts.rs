// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Signing in, and staying signed in.

use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use beerus::{Error, Result};
use gateon_proto::v1;

use super::bindings::{self, Bindings};
use crate::data::{Db, User, Users};
use crate::domain::gate::{Gate, Slot};
use crate::domain::lockout::{Lockout, Verdict};
use crate::domain::secret::{self, Seal};
use crate::domain::token::{Challenge, Session, Signer};
use crate::domain::{fail, network};

/// How many networks an account is known by.
const MOST_SOURCES: usize = 8;
/// How long a caller who is signed in waits for a hash slot.
const PATIENCE: Duration = Duration::from_secs(2);

/// The accounts of the gateway, and everything a sign-in is checked against.
#[derive(Debug)]
pub struct Accounts {
    pub(super) users: Users,
    pub(super) bindings: Bindings,
    keys: RwLock<Arc<Keys>>,
    lockout: Lockout,
    gate: Gate,
    /// Unix seconds.
    pub(super) clock: fn() -> i64,
}

/// What is derived from the session key.
#[derive(Debug)]
pub(super) struct Keys {
    pub(super) signer: Signer,
    pub(super) seal: Seal,
}

impl Keys {
    fn new(session_key: &str) -> Result<Arc<Self>> {
        let key = session_key
            .as_bytes()
            .first_chunk::<32>()
            .ok_or_else(|| fail::invalid("the session key must be at least 32 bytes"))?;
        Ok(Arc::new(Self { signer: Signer::new(key)?, seal: Seal::new(key)? }))
    }
}

/// A password was right: now the second factor.
#[derive(Clone, Debug)]
pub struct SecondStep {
    /// The account.
    pub user: v1::User,
    /// Proves the password step to the next one.
    pub challenge: String,
    /// Whether the account has not signed in from this network before.
    pub is_new_place: bool,
}

pub(super) fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn has_signed_in_from(user: &User, source: &str) -> bool {
    user.login_sources.split(',').any(|s| s == source)
}

/// An account as the API shows it: without its hashes and secrets.
pub(super) fn public(user: &User) -> v1::User {
    v1::User {
        id: user.id.clone(),
        username: user.username.clone(),
        role: user.role.clone(),
        two_factor_enabled: user.two_factor_enabled,
        two_factor_pending: user.two_factor_pending,
        disabled: user.disabled,
        ..v1::User::default()
    }
}

impl Accounts {
    /// The accounts in `db`, with sessions signed under `session_key` and
    /// `hashes` passwords checked at once.
    ///
    /// # Errors
    /// When the key is too short.
    pub fn new(db: Db, session_key: &str, hashes: usize) -> Result<Self> {
        // Made now, or the first stranger's wrong name would take twice as
        // long as a wrong password.
        secret::is_password(None, "");
        Ok(Self {
            users: Users::new(db),
            bindings: Bindings::default(),
            keys: RwLock::new(Keys::new(session_key)?),
            lockout: Lockout::default(),
            gate: Gate::new(hashes),
            clock: now,
        })
    }

    pub(super) fn keys(&self) -> Arc<Keys> {
        self.keys.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Whether the first administrator is still to be made.
    ///
    /// # Errors
    /// When the database cannot be read, which is not the same as empty.
    pub fn is_empty(&self) -> Result<bool> {
        self.users.is_empty()
    }

    /// Puts another session key in force. Second factors move to it, and
    /// every session ends.
    ///
    /// # Errors
    /// When the key is too short, or a second factor cannot be moved.
    pub fn set_session_key(&self, session_key: &str) -> Result<()> {
        let next = Keys::new(session_key)?;
        let mut keys = self.keys.write().unwrap_or_else(PoisonError::into_inner);
        self.each_sealed_otherwise(&next.seal, |user| {
            let moved = next.seal.close(&keys.seal.open(&user.two_factor_secret)?)?;
            self.users.set(&user.id, vec![User::TWO_FACTOR_SECRET.set(moved)]).map(drop)
        })?;
        *keys = next;
        Ok(())
    }

    /// Moves the second factors that are still under the `previous` session
    /// key to the one in force. Says how many it moved, and how many are
    /// under neither.
    ///
    /// # Errors
    /// When the previous key is too short, or the database fails.
    pub fn settle_factors(&self, previous: Option<&str>) -> Result<(usize, usize)> {
        let about = |e: Error| fail::invalid(format!("GATEON_PREVIOUS_SESSION_KEY: {}", e.message));
        let (previous, now) = (previous.map(Keys::new).transpose().map_err(about)?, self.keys());
        let (mut moved, mut lost) = (0, 0);
        self.each_sealed_otherwise(&now.seal, |user| {
            let Some(secret) = previous.as_ref().and_then(|keys| keys.seal.open(&user.two_factor_secret).ok()) else {
                lost += 1;
                return Ok(());
            };
            self.users.set(&user.id, vec![User::TWO_FACTOR_SECRET.set(now.seal.close(&secret)?)])?;
            moved += 1;
            Ok(())
        })?;
        Ok((moved, lost))
    }

    /// Goes through the accounts whose second factor `seal` does not open.
    fn each_sealed_otherwise(&self, seal: &Seal, mut each: impl FnMut(&User) -> Result<()>) -> Result<()> {
        for page in 0.. {
            let users = self.users.list(page, 0, "")?.users;
            if users.is_empty() {
                break;
            }
            let other = |user: &&User| !user.two_factor_secret.is_empty() && seal.open(&user.two_factor_secret).is_err();
            users.iter().filter(other).try_for_each(&mut each)?;
        }
        Ok(())
    }

    /// Checks a password. What opens the session is the second factor.
    ///
    /// # Errors
    /// [`fail::credentials`], [`fail::locked`], [`fail::disabled`] or
    /// [`fail::busy`].
    pub fn sign_in(&self, username: &str, password: &str, from: IpAddr) -> Result<SecondStep> {
        let user = self.check_password(username, password, from)?;
        let challenge = self.challenge(&user.id, None)?;
        // As it was before this.
        let is_new_place = !has_signed_in_from(&user, &network::neighbourhood(from));
        Ok(SecondStep { user: public(&user), challenge, is_new_place })
    }

    pub(super) fn challenge(&self, id: &str, replacement: Option<(String, String)>) -> Result<String> {
        let binding = self.binding(id)?.ok_or_else(fail::credentials)?;
        self.keys().signer.challenge(&Challenge { id: id.to_owned(), binding, replacement })
    }

    pub(super) fn check_password(&self, username: &str, password: &str, from: IpAddr) -> Result<User> {
        let user = self.users.by_name(username)?;
        let source = network::neighbourhood(from);
        let is_known = user.as_ref().is_some_and(|u| has_signed_in_from(u, &source));
        // A name nobody has is counted like one somebody has, apart from any
        // account's id.
        let account = user.as_ref().map_or_else(|| format!("name:{username}"), |u| u.id.clone());
        match self.lockout.check(&account, &source, Instant::now()) {
            Verdict::Open => {}
            Verdict::KnownOnly if is_known => {}
            Verdict::KnownOnly => {
                self.lockout.renew(&account, Instant::now());
                return Err(fail::locked());
            }
            Verdict::Locked => return Err(fail::locked()),
        }
        let is_right = {
            let _slot = self.slot(is_known)?;
            secret::is_password(user.as_ref().map(|u| u.password.as_str()), password)
        };
        let Some(user) = user.filter(|_| is_right) else {
            self.lockout.fail(&account, &source, Instant::now());
            return Err(fail::credentials());
        };
        if user.disabled {
            return Err(fail::disabled());
        }
        self.lockout.succeed(&account, &source);
        if !is_known {
            let known = user.login_sources.split(',').filter(|s| !s.is_empty()).take(MOST_SOURCES - 1);
            let sources = std::iter::once(source.as_str()).chain(known).collect::<Vec<_>>().join(",");
            self.users.set(&user.id, vec![User::LOGIN_SOURCES.set(sources)])?;
        }
        Ok(user)
    }

    fn slot(&self, is_known: bool) -> Result<Slot<'_>> {
        let slot = self.gate.try_enter();
        slot.or_else(|| is_known.then(|| self.gate.try_enter_reserve()).flatten()).ok_or_else(fail::busy)
    }

    /// Runs password work for a caller who is signed in.
    pub(super) fn hashing<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        let _slot = self.gate.enter(PATIENCE).ok_or_else(fail::busy)?;
        work()
    }

    /// The state of the account's sessions now; `None` when it may have none.
    pub(super) fn binding(&self, id: &str) -> Result<Option<String>> {
        if let Some(binding) = self.bindings.get(id, Instant::now()) {
            return Ok(Some(binding));
        }
        let read_at = self.bindings.changes();
        let binding = self.users.by_id(id)?.as_ref().and_then(bindings::of);
        if let Some(binding) = &binding {
            self.bindings.put(id, binding, read_at, Instant::now());
        }
        Ok(binding)
    }

    /// Whose session `token` is, as far as can be told without the database:
    /// the second half is true when that is enough.
    ///
    /// # Errors
    /// [`fail::session`].
    pub fn peek(&self, token: &str) -> Result<(Session, bool)> {
        let session = self.keys().signer.read_session(token).ok_or_else(fail::session)?;
        match self.bindings.get(&session.id, Instant::now()) {
            Some(binding) if secret::is_same(&binding, &session.binding) => Ok((session, true)),
            // Another gateway may have changed the account, and the session
            // may be newer than what is remembered here.
            _ => Ok((session, false)),
        }
    }

    /// Whether `token` is a session of the dashboard, current or not.
    pub fn is_session(&self, token: &str) -> bool {
        self.keys().signer.read_session(token).is_some()
    }

    /// Whether a session [`Accounts::peek`] could not vouch for is current.
    ///
    /// # Errors
    /// [`fail::session`], or the database's.
    pub fn confirm(&self, session: &Session) -> Result<()> {
        let read_at = self.bindings.changes();
        let current = self.users.by_id(&session.id)?.as_ref().and_then(bindings::of).ok_or_else(fail::session)?;
        self.bindings.put(&session.id, &current, read_at, Instant::now());
        if secret::is_same(&current, &session.binding) { Ok(()) } else { Err(fail::session()) }
    }

    /// Ends every session of an account.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn sign_out(&self, id: &str) -> Result<()> {
        self.users.end_sessions(id)?;
        self.bindings.forget(id);
        Ok(())
    }

    /// Ends every session of everybody, and says how many accounts that is.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub(super) fn end_all_sessions(&self) -> Result<u64> {
        let ended = self.users.end_all_sessions()?;
        self.bindings.forget_all();
        Ok(ended)
    }

    /// Opens the session of an account whose second factor was right.
    pub(super) fn open_session(&self, id: &str) -> Result<(String, v1::User)> {
        let user = self.users.by_id(id)?.ok_or_else(fail::credentials)?;
        if user.disabled {
            return Err(fail::disabled());
        }
        if !user.two_factor_enabled {
            return Err(Error::internal_msg("a session was asked for without a second factor"));
        }
        let binding = bindings::of(&user).ok_or_else(fail::disabled)?;
        let session = Session { id: user.id.clone(), username: user.username.clone(), role: user.role.clone(), binding };
        Ok((self.keys().signer.session(&session)?, public(&user)))
    }
}
