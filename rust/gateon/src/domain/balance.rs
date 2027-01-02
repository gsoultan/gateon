// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which of a service's backends gets the next request.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use super::hail::Version;
use super::queue::Queue;
use super::service::Policy;
use super::target::Target;
use super::times::Times;

/// The longest round of turns. Weights that would need a longer one are
/// rounded.
const LONGEST: usize = 1024;
/// The least a failed answer counts for where the soonest answer wins: a
/// backend that fails at once is not a fast one.
const FAILED: Duration = Duration::from_secs(1);
/// How many answers the average looks back on.
const MEMORY: u64 = 8;

/// A backend, and how it is doing. One outlives the configuration it was
/// made for, as long as the next one still names it.
#[derive(Debug)]
pub struct Backend {
    /// What tells it from every other, for as long as the gateway runs.
    pub serial: u64,
    /// Its address, as it was written.
    pub url: String,
    /// Its address.
    pub target: Target,
    /// Its address, as a request to it has it in `Host`.
    pub authority: String,
    /// How it is told who the client is, before anything else.
    pub hail: Option<Version>,
    is_down: AtomicBool,
    is_lost: AtomicBool,
    /// The requests it is working on.
    pub open: AtomicU32,
    /// Where requests wait while it has as many as it may.
    pub queue: Queue,
    /// The requests it has answered.
    pub requests: AtomicU64,
    /// Those of them it failed.
    pub errors: AtomicU64,
    /// How long the last of them took.
    pub times: Times,
    /// How long it took for all of them together.
    pub micros: AtomicU64,
    /// How long it has been taking to begin an answer; zero before the first.
    usual: AtomicU64,
}

impl Backend {
    /// A backend nobody has asked anything of yet.
    pub fn new(url: &str, target: Target, hail: Option<Version>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            serial: NEXT.fetch_add(1, Ordering::Relaxed),
            url: url.to_owned(),
            authority: target.authority(),
            target,
            hail,
            is_down: AtomicBool::new(false),
            is_lost: AtomicBool::new(false),
            open: AtomicU32::new(0),
            queue: Queue::default(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            times: Times::default(),
            micros: AtomicU64::new(0),
            usual: AtomicU64::new(0),
        }
    }

    /// Whether it is in rotation.
    pub fn is_up(&self) -> bool {
        !self.is_down.load(Ordering::Relaxed)
    }

    /// Puts it in rotation or takes it out.
    pub fn set_up(&self, is_up: bool) {
        self.is_down.store(!is_up, Ordering::Relaxed);
    }

    /// Keeps whether it could be connected to. Answers whether that is news.
    pub fn is_news(&self, is_lost: bool) -> bool {
        // Most of the time it is not, and nothing is written.
        self.is_lost.load(Ordering::Relaxed) != is_lost && self.is_lost.swap(is_lost, Ordering::Relaxed) != is_lost
    }

    /// Counts a request that is over: how long until the answer began, and
    /// until it ended.
    pub fn record(&self, is_failed: bool, began: Duration, ended: Duration) {
        let micros = |time: Duration| u64::try_from(time.as_micros()).unwrap_or(u64::MAX);
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.errors.fetch_add(u64::from(is_failed), Ordering::Relaxed);
        self.micros.fetch_add(micros(ended), Ordering::Relaxed);
        self.times.add(ended);
        let took = micros(if is_failed { began.max(FAILED) } else { began }).max(1);
        // Two at once may lose one of the two, which an average survives.
        let usual = match self.usual.load(Ordering::Relaxed) {
            0 => took,
            usual => (usual.saturating_mul(MEMORY - 1).saturating_add(took) / MEMORY).max(1),
        };
        self.usual.store(usual, Ordering::Relaxed);
    }

    fn price(&self) -> u64 {
        self.usual.load(Ordering::Relaxed).saturating_mul(u64::from(self.open.load(Ordering::Relaxed)) + 1)
    }
}

/// Something a backend is working on, for as long as this lives.
#[derive(Debug)]
pub struct Open(Arc<Backend>);

impl Open {
    /// Counts one more.
    pub fn at(backend: &Arc<Backend>) -> Self {
        backend.open.fetch_add(1, Ordering::Relaxed);
        Self(backend.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// How requests are shared out.
#[derive(Debug)]
pub struct Balance {
    policy: Policy,
    /// Who has each turn of a round, by their place among the backends.
    turns: Vec<usize>,
    next: AtomicUsize,
}

impl Balance {
    /// Shares by `policy` among backends of these weights.
    pub fn new(policy: Policy, weights: &[u32]) -> Self {
        Self { policy, turns: turns(weights), next: AtomicUsize::new(0) }
    }

    /// The backend the next request goes to; none when no one is in
    /// rotation. One of weight zero stands by until all others are out.
    pub fn choose<'a, B: AsRef<Backend>>(&self, backends: &'a [B]) -> Option<&'a B> {
        let of = |turn: &usize| backends.get(*turn).filter(|b| b.as_ref().is_up());
        let round = self.turns.len();
        // Everybody starts at another place, so that equals take turns.
        let start = self.next.fetch_add(1, Ordering::Relaxed).checked_rem(round).unwrap_or(0);
        let mut line = self.turns.iter().cycle().skip(start).take(round).filter_map(of);
        let chosen = match self.policy {
            Policy::RoundRobin => line.next(),
            Policy::LeastConnections => line.min_by_key(|b| b.as_ref().open.load(Ordering::Relaxed)),
            Policy::Predictive => line.min_by_key(|b| b.as_ref().price()),
        };
        chosen.or_else(|| backends.iter().find(|b| b.as_ref().is_up()))
    }
}

/// A round in which everybody has as many turns as their weight, spread
/// evenly. Whoever weighs nothing has none, unless nobody weighs anything:
/// then nobody was given a weight.
fn turns(weights: &[u32]) -> Vec<usize> {
    if weights.iter().all(|w| *w == 0) {
        return (0..weights.len()).collect();
    }
    let divisor = weights.iter().copied().fold(0, common).max(1);
    let mut weights: Vec<u64> = weights.iter().map(|w| u64::from(w / divisor)).collect();
    let total: u64 = weights.iter().sum();
    let longest = LONGEST.max(weights.len()) as u64;
    if total > longest {
        for weight in weights.iter_mut().filter(|w| **w > 0) {
            *weight = (*weight * longest / total).max(1);
        }
    }
    let total = weights.iter().sum::<u64>().cast_signed();
    let mut credit = vec![0i64; weights.len()];
    (0..total)
        .filter_map(|_| {
            credit.iter_mut().zip(&weights).for_each(|(credit, weight)| *credit += weight.cast_signed());
            let (at, most) = credit.iter_mut().enumerate().rev().max_by_key(|(_, credit)| **credit)?;
            *most -= total;
            Some(at)
        })
        .collect()
}

fn common(a: u32, b: u32) -> u32 {
    if b == 0 { a } else { common(b, a % b) }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::domain::target::Scheme;

    fn backends(count: usize) -> Vec<Arc<Backend>> {
        let target = || Target { scheme: Scheme::Http, host: "h".into(), port: 1, base: String::new() };
        (0..count).map(|n| Arc::new(Backend::new(&n.to_string(), target(), None))).collect()
    }

    fn share(balance: &Balance, backends: &[Arc<Backend>], times: usize) -> Vec<usize> {
        let mut share = vec![0; backends.len()];
        for _ in 0..times {
            let chosen = balance.choose(backends).and_then(|b| b.url.parse::<usize>().ok());
            if let Some(slot) = chosen.and_then(|n| share.get_mut(n)) {
                *slot += 1;
            }
        }
        share
    }

    #[test]
    fn a_round_is_shared_by_weight() {
        for (weights, round) in [
            (&[1, 1][..], &[0, 1][..]),
            (&[3, 1], &[0, 0, 1, 0]),
            (&[30, 10], &[0, 0, 1, 0]),
            (&[0, 2, 2], &[1, 2]),
            (&[], &[]),
            (&[0, 0], &[0, 1]),
        ] {
            assert_eq!(turns(weights), round, "{weights:?}");
        }
        let long = turns(&[u32::MAX, 1, 7]);
        assert!(long.len() <= LONGEST + 2 && long.contains(&1) && long.contains(&2), "{}", long.len());
    }

    #[test]
    fn turns_are_taken_by_who_is_there() {
        let three = backends(3);
        let balance = Balance::new(Policy::RoundRobin, &[2, 1, 0]);
        assert_eq!(share(&balance, &three, 30), [20, 10, 0]);
        three.iter().take(1).for_each(|b| b.set_up(false));
        assert_eq!(share(&balance, &three, 30), [0, 30, 0]);
        three.iter().take(2).for_each(|b| b.set_up(false));
        assert_eq!(share(&balance, &three, 30), [0, 0, 30], "the one that stands by");
        three.iter().for_each(|b| b.set_up(false));
        assert_eq!(share(&balance, &three, 30), [0, 0, 0]);
        assert_eq!(share(&Balance::new(Policy::RoundRobin, &[]), &[], 3), [0; 0]);
    }

    #[test]
    fn the_idle_and_the_quick_are_preferred() {
        let two = backends(2);
        let least = Balance::new(Policy::LeastConnections, &[1, 1]);
        assert_eq!(share(&least, &two, 10), [5, 5], "equals take turns");
        two.iter().take(1).for_each(|b| b.open.store(3, Ordering::Relaxed));
        assert_eq!(share(&least, &two, 10), [0, 10]);

        let two = backends(2);
        let soonest = Balance::new(Policy::Predictive, &[1, 1]);
        let ms = Duration::from_millis;
        two.iter().zip([1, 50]).for_each(|(b, took)| b.record(false, ms(took), ms(took)));
        assert_eq!(share(&soonest, &two, 10), [10, 0]);
        two.iter().take(1).for_each(|b| b.record(true, ms(0), ms(0)));
        assert_eq!(share(&soonest, &two, 10), [0, 10], "failing at once is not being quick");
    }
}
