// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether a service that fails is asked at all.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::domain::policy;

/// How long a client is told to wait while one request is tried.
const TRYING: Duration = Duration::from_secs(1);

/// What is known of the service.
#[derive(Debug)]
enum State {
    /// It is asked. The failures are counted since then.
    Closed(Instant),
    /// It is not, since then.
    Open(Instant),
    /// One request finds out how it is.
    Trying,
}

/// Opens when too many of a service's answers are failures.
#[derive(Debug)]
pub struct Breaker {
    settings: policy::Breaker,
    state: Mutex<State>,
    /// Changes each time the state does. It is even while requests pass, and
    /// then nobody waits for the lock.
    turn: AtomicU64,
    seen: AtomicU32,
    failed: AtomicU32,
}

/// A request that was let on. What came of it has to be told; one that is
/// dropped before that found out nothing.
#[derive(Debug)]
pub struct Ticket<'a> {
    breaker: &'a Breaker,
    turn: u64,
    is_trial: bool,
}

impl Breaker {
    pub(super) fn new(settings: policy::Breaker) -> Self {
        let (turn, seen, failed) = (AtomicU64::new(0), AtomicU32::new(0), AtomicU32::new(0));
        Self { settings, state: Mutex::new(State::Closed(Instant::now())), turn, seen, failed }
    }

    /// How it is, in the word the dashboard has for it.
    pub fn state(&self) -> &'static str {
        match &*self.state.lock().unwrap_or_else(PoisonError::into_inner) {
            State::Closed(_) => "closed",
            State::Open(_) => "open",
            State::Trying => "half-open",
        }
    }

    /// Lets a request on.
    ///
    /// # Errors
    /// How long until the service is tried again.
    pub fn enter(&self) -> Result<Ticket<'_>, Duration> {
        let turn = self.turn.load(Ordering::Acquire);
        if turn.is_multiple_of(2) {
            return Ok(Ticket { breaker: self, turn, is_trial: false });
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let turn = self.turn.load(Ordering::Acquire);
        match &*state {
            State::Closed(_) => Ok(Ticket { breaker: self, turn, is_trial: false }),
            State::Trying => Err(TRYING),
            State::Open(since) => match self.settings.rest.checked_sub(since.elapsed()).filter(|wait| !wait.is_zero()) {
                Some(wait) => Err(wait),
                None => {
                    *state = State::Trying;
                    Ok(Ticket { breaker: self, turn, is_trial: true })
                }
            },
        }
    }

    fn change(&self, state: &mut State, to: State) {
        let is_odd = self.turn.load(Ordering::Acquire) % 2 == 1;
        self.seen.store(0, Ordering::Relaxed);
        self.failed.store(0, Ordering::Relaxed);
        // From open to open it stays odd.
        let step = if is_odd == matches!(to, State::Closed(_)) { 1 } else { 2 };
        *state = to;
        self.turn.fetch_add(step, Ordering::AcqRel);
    }

    fn note(&self, turn: u64, is_failed: bool) {
        // An answer to a request of an earlier time says nothing of now.
        if self.turn.load(Ordering::Acquire) != turn {
            return;
        }
        self.seen.fetch_add(1, Ordering::Relaxed);
        if !is_failed {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let State::Closed(since) = &mut *state else { return };
        if since.elapsed() >= self.settings.window {
            *since = Instant::now();
            self.seen.store(1, Ordering::Relaxed);
            self.failed.store(0, Ordering::Relaxed);
        }
        let failed = self.failed.fetch_add(1, Ordering::Relaxed) + 1;
        let seen = self.seen.load(Ordering::Relaxed).max(failed);
        if seen >= self.settings.least && f64::from(failed) / f64::from(seen) >= self.settings.threshold {
            self.change(&mut state, State::Open(Instant::now()));
        }
    }
}

impl Ticket<'_> {
    /// How the service did.
    pub fn tell(mut self, is_failed: bool) {
        if !std::mem::take(&mut self.is_trial) {
            return self.breaker.note(self.turn, is_failed);
        }
        let mut state = self.breaker.state.lock().unwrap_or_else(PoisonError::into_inner);
        let to = if is_failed { State::Open(Instant::now()) } else { State::Closed(Instant::now()) };
        self.breaker.change(&mut state, to);
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        if self.is_trial {
            // The next one finds out.
            let mut state = self.breaker.state.lock().unwrap_or_else(PoisonError::into_inner);
            let rest = self.breaker.settings.rest;
            *state = State::Open(Instant::now().checked_sub(rest).unwrap_or_else(Instant::now));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn breaker(window: Duration, rest: Duration) -> Breaker {
        Breaker::new(policy::Breaker { threshold: 0.5, least: 4, window, rest })
    }

    fn tell(breaker: &Breaker, all: &[bool]) -> bool {
        all.iter().all(|is_failed| breaker.enter().map(|ticket| ticket.tell(*is_failed)).is_ok())
    }

    const LONG: Duration = Duration::from_secs(60);

    #[test]
    fn a_service_that_fails_is_left_alone_and_then_tried_by_one() {
        let breaker = breaker(LONG, Duration::ZERO);
        let late = breaker.enter();
        assert!(tell(&breaker, &[true, false, false, true]));
        // Open, and it has rested: one may go, and nobody else meanwhile.
        let trial = breaker.enter();
        assert!(trial.as_ref().is_ok_and(|t| t.is_trial) && breaker.enter().is_err());
        // One that found out nothing leaves it to the next.
        drop(trial);
        assert!(tell(&breaker, &[true]) && breaker.enter().is_ok_and(|t| t.is_trial));
        assert!(tell(&breaker, &[false]) && breaker.enter().is_ok_and(|t| !t.is_trial));
        // What was asked before all this is no news.
        late.into_iter().for_each(|ticket| ticket.tell(true));
        assert_eq!(breaker.failed.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn it_takes_enough_answers_of_one_window_to_judge() {
        let open = breaker(LONG, LONG);
        assert!(tell(&open, &[true, true, true]) && tell(&open, &[true]));
        assert!(open.enter().is_err_and(|wait| wait > LONG / 2));
        let forgetful = breaker(Duration::ZERO, LONG);
        assert!(tell(&forgetful, &[true; 20]) && forgetful.enter().is_ok());
        let mostly = breaker(LONG, LONG);
        assert!(tell(&mostly, &[false, false, false, true, false, true]) && mostly.enter().is_ok());
    }
}
