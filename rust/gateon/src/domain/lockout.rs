// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Failed sign-ins, counted for each account and for each place they came
//! from.
//!
//! Counting by account alone would let anyone lock an administrator out by
//! guessing; counting by place alone would let many places guess. So five
//! failures from one place lock that place out of that account, and twenty
//! from anywhere leave the account open only to places it has signed in from.

use std::hash::Hash;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::bounded::Bounded;

const PAIRS: usize = 16_384;
const ACCOUNTS: usize = 4_096;
const PAIR_LIMIT: u32 = 5;
const ACCOUNT_LIMIT: u32 = 20;

/// How long a lock lasts, and how long failures are remembered.
pub const WINDOW: Duration = Duration::from_secs(15 * 60);

/// What may happen next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Check the password.
    Open,
    /// This place has failed too often.
    Locked,
    /// Only a place the account knows may go on.
    KnownOnly,
}

#[derive(Debug)]
struct Window {
    failures: u32,
    start: Instant,
    locked_until: Option<Instant>,
}

impl Window {
    fn is_locked(&self, now: Instant) -> bool {
        self.locked_until.is_some_and(|until| now < until)
    }
}

/// The failures so far. An account is named by its id, or by what was typed
/// when there is none, so both are told apart by nobody outside.
#[derive(Debug)]
pub struct Lockout(Mutex<Tables>);

#[derive(Debug)]
struct Tables {
    pairs: Bounded<([u8; 16], String), Window>,
    accounts: Bounded<[u8; 16], Window>,
}

impl Default for Lockout {
    fn default() -> Self {
        Self(Mutex::new(Tables { pairs: Bounded::new(PAIRS), accounts: Bounded::new(ACCOUNTS) }))
    }
}

/// A name of fixed size: the caller chooses what it types, so the table must
/// not keep it.
fn digest(account: &str) -> [u8; 16] {
    let mut out = [0; 16];
    let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, account.as_bytes());
    out.iter_mut().zip(sum.as_ref()).for_each(|(o, s)| *o = *s);
    out
}

impl Lockout {
    /// Whether a password may be checked.
    pub fn check(&self, account: &str, source: &str, now: Instant) -> Verdict {
        let account = digest(account);
        let mut tables = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if tables.pairs.get(&(account, source.to_owned())).is_some_and(|w| w.is_locked(now)) {
            return Verdict::Locked;
        }
        if tables.accounts.get(&account).is_some_and(|w| w.is_locked(now)) {
            return Verdict::KnownOnly;
        }
        Verdict::Open
    }

    /// Counts a wrong password.
    pub fn fail(&self, account: &str, source: &str, now: Instant) {
        let account = digest(account);
        let mut tables = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        count(&mut tables.pairs, (account, source.to_owned()), PAIR_LIMIT, now);
        count(&mut tables.accounts, account, ACCOUNT_LIMIT, now);
    }

    /// Keeps an account closed to strangers while they still try.
    pub fn renew(&self, account: &str, now: Instant) {
        let mut tables = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(window) = tables.accounts.get(&digest(account)) {
            window.locked_until = Some(now + WINDOW);
        }
    }

    /// Forgets the failures of a place that got it right.
    pub fn succeed(&self, account: &str, source: &str) {
        let mut tables = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        tables.pairs.remove(&(digest(account), source.to_owned()));
    }
}

fn count<K: Eq + Hash + Clone>(table: &mut Bounded<K, Window>, key: K, limit: u32, now: Instant) {
    let over = |w: &Window| now.saturating_duration_since(w.start) >= WINDOW && !w.is_locked(now);
    if table.get(&key).is_none_or(|w| over(w)) {
        table.insert(key.clone(), Window { failures: 0, start: now, locked_until: None });
    }
    let Some(window) = table.get(&key) else { return };
    window.failures += 1;
    if window.failures >= limit {
        *window = Window { failures: 0, start: now, locked_until: Some(now + WINDOW) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_failures_lock_the_place_and_not_the_account() {
        let (lockout, now) = (Lockout::default(), Instant::now());
        for _ in 0..4 {
            lockout.fail("ann", "192.0.2.0/24", now);
        }
        assert_eq!(lockout.check("ann", "192.0.2.0/24", now), Verdict::Open);
        lockout.fail("ann", "192.0.2.0/24", now);
        assert_eq!(lockout.check("ann", "192.0.2.0/24", now), Verdict::Locked);
        assert_eq!(lockout.check("ann", "198.51.100.0/24", now), Verdict::Open);
        assert_eq!(lockout.check("bob", "192.0.2.0/24", now), Verdict::Open);
        assert_eq!(lockout.check("ann", "192.0.2.0/24", now + WINDOW), Verdict::Open);
    }

    #[test]
    fn guesses_from_everywhere_leave_only_known_places() {
        let (lockout, now) = (Lockout::default(), Instant::now());
        for n in 0..20 {
            lockout.fail("ann", &format!("10.0.{n}.0/24"), now);
        }
        assert_eq!(lockout.check("ann", "203.0.113.0/24", now), Verdict::KnownOnly);
        let later = now + WINDOW / 2;
        lockout.renew("ann", later);
        assert_eq!(lockout.check("ann", "203.0.113.0/24", now + WINDOW), Verdict::KnownOnly);
        assert_eq!(lockout.check("ann", "203.0.113.0/24", later + WINDOW), Verdict::Open);
    }

    #[test]
    fn a_right_password_clears_the_place() {
        let (lockout, now) = (Lockout::default(), Instant::now());
        for _ in 0..4 {
            lockout.fail("ann", "a", now);
        }
        lockout.succeed("ann", "a");
        lockout.fail("ann", "a", now);
        assert_eq!(lockout.check("ann", "a", now), Verdict::Open);
    }
}
