// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How many password hashes run at once.
//!
//! One takes tens of milliseconds of a core by design. Without a bound,
//! sign-in requests would be the cheapest way to take the proxy's cores.

use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

const MOST_WAITING: usize = 64;

/// The slots. One more is kept for places an account has signed in from, so
/// strangers cannot keep an administrator out by filling the rest.
#[derive(Debug)]
pub struct Gate {
    state: Mutex<State>,
    freed: Condvar,
    size: usize,
}

#[derive(Debug, Default)]
struct State {
    taken: usize,
    waiting: usize,
    reserve_taken: bool,
}

/// A slot, given back when dropped.
#[derive(Debug)]
pub struct Slot<'a> {
    gate: &'a Gate,
    reserve: bool,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock().unwrap_or_else(PoisonError::into_inner);
        if self.reserve {
            state.reserve_taken = false;
        } else {
            state.taken -= 1;
            self.gate.freed.notify_one();
        }
    }
}

impl Gate {
    /// A gate of `size` slots and the one in reserve.
    pub fn new(size: usize) -> Self {
        Self { state: Mutex::default(), freed: Condvar::new(), size: size.max(1) }
    }

    /// A slot, if one is free now.
    pub fn try_enter(&self) -> Option<Slot<'_>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (state.taken < self.size).then(|| {
            state.taken += 1;
            Slot { gate: self, reserve: false }
        })
    }

    /// The slot in reserve, if it is free now.
    pub fn try_enter_reserve(&self) -> Option<Slot<'_>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (!state.reserve_taken).then(|| {
            state.reserve_taken = true;
            Slot { gate: self, reserve: true }
        })
    }

    /// A slot, waiting up to `patience` for one. For callers with a session.
    pub fn enter(&self, patience: Duration) -> Option<Slot<'_>> {
        let deadline = Instant::now() + patience;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.taken >= self.size && state.waiting >= MOST_WAITING {
            return None;
        }
        state.waiting += 1;
        while state.taken >= self.size {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                state.waiting -= 1;
                return None;
            }
            state = self.freed.wait_timeout(state, left).unwrap_or_else(PoisonError::into_inner).0;
        }
        state.waiting -= 1;
        state.taken += 1;
        Some(Slot { gate: self, reserve: false })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_holds_no_more_than_its_size() {
        let gate = Gate::new(2);
        let (a, b) = (gate.try_enter(), gate.try_enter());
        assert!(a.is_some() && b.is_some() && gate.try_enter().is_none());
        let reserve = gate.try_enter_reserve();
        assert!(reserve.is_some() && gate.try_enter_reserve().is_none());
        assert!(gate.enter(Duration::from_millis(5)).is_none());
        drop(a);
        assert!(gate.enter(Duration::ZERO).is_some());
        drop(reserve);
        assert!(gate.try_enter_reserve().is_some());
    }

    #[test]
    fn a_waiter_gets_the_slot_that_is_freed() {
        let gate = Gate::new(1);
        let held = gate.try_enter();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| gate.enter(Duration::from_secs(20)).is_some());
            while gate.state.lock().map_or(0, |s| s.waiting) == 0 {
                std::thread::yield_now();
            }
            drop(held);
            assert!(waiter.join().unwrap_or(false));
        });
    }
}
