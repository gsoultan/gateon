// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The state of each account a session was opened under, remembered so that
//! a request with a session does not read the database.

use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256};
use data_encoding::HEXLOWER;

use crate::data::User;

/// What a session depends on, as one value: change any part of it and every
/// session opened before has ended. `None` for an account that may have none.
pub fn of(user: &User) -> Option<String> {
    if user.disabled {
        return None;
    }
    let mut hash = Context::new(&SHA256);
    let enrolled = if user.two_factor_enabled { "enrolled" } else { "" };
    for field in [user.password.as_str(), &user.role, &user.session_epoch.to_string(), enrolled] {
        // With its length, so that no two states read the same.
        hash.update(&field.len().to_le_bytes());
        hash.update(field.as_bytes());
    }
    hash.finish().as_ref().first_chunk::<16>().map(|half| HEXLOWER.encode(half))
}

/// The remembered ones. Only ids from the accounts table get in.
#[derive(Debug)]
pub struct Bindings {
    state: RwLock<State>,
    /// How long an answer is believed. Changes made here are seen at once;
    /// this is for those another gateway made on the same database.
    pub(super) believed: Duration,
}

impl Default for Bindings {
    fn default() -> Self {
        Self { state: RwLock::default(), believed: Duration::from_secs(30) }
    }
}

#[derive(Debug, Default)]
struct State {
    held: HashMap<String, (String, Instant)>,
    /// Raised by every change, so that an answer read before one is not
    /// remembered after it.
    changes: u64,
}

impl Bindings {
    /// The remembered state of an account.
    pub fn get(&self, id: &str, now: Instant) -> Option<String> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        state.held.get(id).filter(|(_, until)| now < *until).map(|(binding, _)| binding.clone())
    }

    /// What to hand to [`Bindings::put`], taken before the database is read.
    pub fn changes(&self) -> u64 {
        self.state.read().unwrap_or_else(PoisonError::into_inner).changes
    }

    /// Remembers what was read, unless an account changed meanwhile.
    pub fn put(&self, id: &str, binding: &str, read_at: u64, now: Instant) {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if state.changes == read_at {
            state.held.insert(id.to_owned(), (binding.to_owned(), now + self.believed));
        }
    }

    /// Forgets an account, because it changed.
    pub fn forget(&self, id: &str) {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        state.changes += 1;
        state.held.remove(id);
    }

    /// Forgets everybody, because all changed.
    pub fn forget_all(&self) {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        state.changes += 1;
        state.held.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_change_that_matters_ends_a_session() {
        let user = User { password: "hash".into(), role: "admin".into(), two_factor_enabled: true, ..User::default() };
        let before = of(&user);
        assert!(before.as_ref().is_some_and(|b| b.len() == 32));
        for changed in [
            User { password: "other".into(), ..user.clone() },
            User { role: "viewer".into(), ..user.clone() },
            User { session_epoch: 1, ..user.clone() },
            User { two_factor_enabled: false, ..user.clone() },
            User { disabled: true, ..user.clone() },
            User { password: "hasha".into(), role: "dmin".into(), ..user.clone() },
        ] {
            assert_ne!(of(&changed), before, "{changed:?}");
        }
        assert_eq!(of(&User { username: "renamed".into(), failed_attempts: 3, ..user }), before);
    }

    #[test]
    fn an_answer_read_before_a_change_is_not_kept_after_it() {
        let (bindings, now) = (Bindings::default(), Instant::now());
        let read_at = bindings.changes();
        bindings.forget("1");
        bindings.put("1", "stale", read_at, now);
        assert_eq!(bindings.get("1", now), None);
        bindings.put("1", "fresh", bindings.changes(), now);
        assert_eq!(bindings.get("1", now).as_deref(), Some("fresh"));
        assert_eq!(bindings.get("1", now + Duration::from_secs(29)).as_deref(), Some("fresh"));
        assert_eq!(bindings.get("1", now + Duration::from_secs(30)), None);
    }
}
