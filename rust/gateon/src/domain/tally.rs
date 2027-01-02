// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What became of requests, counted as they end. Any core adds to a count,
//! and none waits for another.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::cause::{Cause, Stage};

/// The methods that are told apart. Any other is the last one.
pub const METHODS: [&str; 10] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE", "OTHER"];
/// The protocols.
pub const PROTOCOLS: [&str; 3] = ["http1", "http2", "http3"];
/// Within how many milliseconds something was done; the last one is for what
/// took longer.
pub const WITHIN: [u32; 12] = [1, 5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000];
/// How many kinds of status there are, by their first digit.
const KINDS: usize = 5;

/// A number that only grows.
#[derive(Debug, Default)]
pub struct Count(AtomicU64);

impl Count {
    /// Adds so many.
    pub fn add(&self, more: u64) {
        // Most are of nothing, and would only take the line from another core.
        if more > 0 {
            self.0.fetch_add(more, Ordering::Relaxed);
        }
    }

    /// How many there were.
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// How long something took.
#[derive(Debug, Default)]
pub struct Clock {
    within: [Count; WITHIN.len() + 1],
    micros: Count,
}

impl Clock {
    fn add(&self, took: Duration) {
        let at = WITHIN.iter().position(|most| took <= Duration::from_millis(u64::from(*most))).unwrap_or(WITHIN.len());
        self.within.get(at).into_iter().for_each(|count| count.add(1));
        self.micros.add(u64::try_from(took.as_micros()).unwrap_or(u64::MAX));
    }

    /// What there is so far.
    pub fn read(&self) -> Read {
        Read { within: self.within.each_ref().map(Count::get), micros: self.micros.get() }
    }
}

/// What a clock said.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Read {
    /// How many took no longer than each of [`WITHIN`], and longer than the
    /// one before.
    pub within: [u64; WITHIN.len() + 1],
    /// How long all took together, in microseconds.
    pub micros: u64,
}

#[expect(clippy::cast_precision_loss, reason = "shown with a few digits")]
impl Read {
    /// How many there were.
    pub fn count(&self) -> u64 {
        self.within.iter().sum()
    }

    /// With another.
    pub fn add(&mut self, other: &Self) {
        self.within.iter_mut().zip(other.within).for_each(|(all, more)| *all += more);
        self.micros += other.micros;
    }

    /// What came after `before`.
    pub fn since(mut self, before: &Self) -> Self {
        self.within.iter_mut().zip(before.within).for_each(|(all, less)| *all = all.saturating_sub(less));
        self.micros = self.micros.saturating_sub(before.micros);
        self
    }

    /// How long one took, in milliseconds.
    pub fn average(&self) -> f64 {
        if self.count() == 0 { 0.0 } else { self.micros as f64 / 1_000.0 / self.count() as f64 }
    }

    /// In how many milliseconds this share of them was done, as well as that
    /// can be told.
    pub fn share(&self, share: f64) -> f64 {
        let (wanted, mut seen, mut from) = (self.count() as f64 * share, 0.0, 0.0);
        for (count, to) in self.within.iter().zip(WITHIN) {
            let (count, to) = (*count as f64, f64::from(to));
            if count > 0.0 && seen + count >= wanted {
                return from + (to - from) * ((wanted - seen) / count);
            }
            (seen, from) = (seen + count, to);
        }
        // Longer than is told apart.
        if self.count() == 0 { 0.0 } else { from }
    }
}

/// The requests of one method.
#[derive(Debug, Default)]
pub struct Method {
    /// By their status. Most routes answer with a few, so there is no room
    /// for those of a kind before the first of it.
    statuses: [OnceLock<Box<[Count; 100]>>; KINDS],
    /// How long they took.
    pub took: Clock,
}

impl Method {
    fn add(&self, status: u16, took: Duration) {
        let (kind, rest) = (usize::from(status / 100).clamp(1, KINDS) - 1, usize::from(status % 100));
        let count = self
            .statuses
            .get(kind)
            .and_then(|all| all.get_or_init(|| Box::new([const { Count(AtomicU64::new(0)) }; 100])).get(rest));
        count.into_iter().for_each(|count| count.add(1));
        self.took.add(took);
    }

    /// How many there were of each status.
    pub fn statuses(&self) -> impl Iterator<Item = (usize, u64)> {
        let kinds = (1..).zip(&self.statuses).filter_map(|(kind, all)| Some((kind, all.get()?)));
        kinds.flat_map(|(kind, all)| (kind * 100..).zip(all.iter().map(Count::get))).filter(|(_, count)| *count > 0)
    }
}

/// What became of a request in the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// The backend had it.
    Forwarded,
    /// The gateway refused it before that.
    Refused,
    /// The gateway answered it itself.
    Answered,
}

impl Fate {
    /// All of them, with their names.
    pub const ALL: [(Self, &'static str); 3] =
        [(Self::Forwarded, "forwarded"), (Self::Refused, "refused"), (Self::Answered, "answered")];
}

/// What is to be known of a request that is over.
#[derive(Clone, Copy, Debug)]
pub struct Done {
    /// Its method, by its place in [`METHODS`].
    pub method: usize,
    /// Its protocol, by its place in [`PROTOCOLS`].
    pub protocol: usize,
    /// What it was answered.
    pub status: u16,
    /// What became of it.
    pub fate: Fate,
    /// Why it did not get what it asked for.
    pub cause: Option<Cause>,
    /// How long it took.
    pub took: Duration,
    /// How long until its answer began, if it did.
    pub began: Option<Duration>,
    /// The bytes of its body.
    pub taken: u64,
    /// Those of its answer.
    pub sent: u64,
    /// Whether the answer was kept, where answers are.
    pub kept: Option<bool>,
    /// How long the answer was before it was compressed, and after.
    pub packed: (u64, u64),
    /// Whether it got an answer after it was sent again.
    pub again: Option<bool>,
    /// Whether it showed that a person sent it.
    pub is_vouched: bool,
}

/// How many there were of each cause.
#[derive(Debug)]
struct Causes([Count; Cause::ALL.len()]);

impl Default for Causes {
    fn default() -> Self {
        Self([const { Count(AtomicU64::new(0)) }; Cause::ALL.len()])
    }
}

/// The requests of a route, or of an entrypoint.
#[derive(Debug, Default)]
pub struct Tally {
    methods: [OnceLock<Box<Method>>; METHODS.len()],
    open: AtomicU64,
    fates: [Count; 3],
    causes: Causes,
    protocols: [Count; PROTOCOLS.len()],
    /// How long until an answer began.
    pub began: Clock,
    /// The bytes of their bodies.
    pub taken: Count,
    /// Those of the answers.
    pub sent: Count,
    /// How many were answered with what was kept.
    pub hits: Count,
    /// How many could not be.
    pub misses: Count,
    /// What was compressed.
    pub unpacked: Count,
    /// How much of it was left.
    pub packed: Count,
    /// How many got an answer after they were sent again.
    pub retried: Count,
    /// How many did not even then.
    pub gave_up: Count,
    /// How many showed that a person sent them.
    pub vouched: Count,
}

impl Tally {
    /// A request came.
    pub fn open(&self) {
        self.open.fetch_add(1, Ordering::Relaxed);
    }

    /// It is over.
    pub fn close(&self, done: &Done) {
        self.open.fetch_sub(1, Ordering::Relaxed);
        self.methods.get(done.method).into_iter().for_each(|all| all.get_or_init(Box::default).add(done.status, done.took));
        self.fates.get(done.fate as usize).into_iter().for_each(|count| count.add(1));
        let cause = done.cause.and_then(|cause| self.causes.0.get(cause as usize));
        cause.into_iter().for_each(|count| count.add(1));
        self.protocols.get(done.protocol).into_iter().for_each(|count| count.add(1));
        done.began.into_iter().for_each(|began| self.began.add(began));
        self.taken.add(done.taken);
        self.sent.add(done.sent);
        let yes_or_no = |what: Option<bool>, yes: &Count, no: &Count| {
            what.map(|is| if is { yes } else { no }).into_iter().for_each(|count| count.add(1));
        };
        yes_or_no(done.kept, &self.hits, &self.misses);
        yes_or_no(done.again, &self.retried, &self.gave_up);
        self.unpacked.add(done.packed.0);
        self.packed.add(done.packed.1);
        self.vouched.add(u64::from(done.is_vouched));
    }

    /// How many are not over.
    pub fn running(&self) -> u64 {
        self.open.load(Ordering::Relaxed)
    }

    /// The requests by method, where there were some.
    pub fn methods(&self) -> impl Iterator<Item = (&'static str, &Method)> {
        METHODS.into_iter().zip(&self.methods).filter_map(|(name, all)| Some((name, &**all.get()?)))
    }

    /// How many there were of each status.
    pub fn statuses(&self) -> BTreeMap<usize, u64> {
        let mut all = BTreeMap::new();
        self.methods().flat_map(|(_, of)| of.statuses()).for_each(|(status, count)| *all.entry(status).or_default() += count);
        all
    }

    /// How long all of them took.
    pub fn took(&self) -> Read {
        let mut all = Read::default();
        self.methods().for_each(|(_, of)| all.add(&of.took.read()));
        all
    }

    /// How many ended like that.
    pub fn fate(&self, fate: Fate) -> u64 {
        self.fates.get(fate as usize).map_or(0, Count::get)
    }

    /// Why requests did not get what they asked for, and how many.
    pub fn causes(&self) -> impl Iterator<Item = (Cause, u64)> {
        Cause::ALL.into_iter().zip(self.causes.0.iter().map(Count::get)).filter(|(_, count)| *count > 0)
    }

    /// How many were turned away there.
    pub fn stage(&self, stage: Stage) -> u64 {
        self.causes().filter(|(cause, _)| cause.stage() == stage).map(|(_, count)| count).sum()
    }

    /// How many came in each protocol.
    pub fn protocols(&self) -> impl Iterator<Item = (&'static str, u64)> {
        PROTOCOLS.into_iter().zip(self.protocols.iter().map(Count::get)).filter(|(_, count)| *count > 0)
    }
}

/// The place of a name among those that are told apart, or the last.
pub fn place(names: &[&str], name: &str) -> usize {
    names.iter().position(|of| *of == name).unwrap_or(names.len() - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(status: u16, millis: u64) -> Done {
        Done {
            method: place(&METHODS, "GET"),
            protocol: 0,
            status,
            fate: Fate::Forwarded,
            cause: None,
            took: Duration::from_millis(millis),
            began: Some(Duration::from_millis(millis / 2)),
            taken: 3,
            sent: 5,
            kept: None,
            packed: (0, 0),
            again: None,
            is_vouched: false,
        }
    }

    #[test]
    fn every_request_is_counted_once_for_each_thing() {
        let tally = Tally::default();
        for one in [
            done(200, 20),
            Done { kept: Some(true), packed: (100, 40), again: Some(true), is_vouched: true, ..done(200, 20) },
            Done {
                fate: Fate::Refused,
                cause: Some(Cause::Jwt),
                kept: Some(false),
                method: place(&METHODS, "BREW"),
                ..done(401, 2)
            },
            Done { cause: Some(Cause::Down), again: Some(false), began: None, protocol: 1, ..done(599, 20_000) },
        ] {
            tally.open();
            assert_eq!(tally.running(), 1);
            tally.close(&one);
        }
        assert_eq!(tally.statuses().into_iter().collect::<Vec<_>>(), [(200, 2), (401, 1), (599, 1)]);
        assert_eq!(
            tally.methods().map(|(name, of)| (name, of.took.read().count())).collect::<Vec<_>>(),
            [("GET", 3), ("OTHER", 1)]
        );
        assert_eq!(Fate::ALL.map(|(fate, _)| tally.fate(fate)), [3, 1, 0]);
        assert_eq!(tally.causes().collect::<Vec<_>>(), [(Cause::Jwt, 1), (Cause::Down, 1)]);
        assert_eq!((tally.stage(Stage::Auth), tally.stage(Stage::Rate)), (1, 0));
        assert_eq!(tally.protocols().collect::<Vec<_>>(), [("http1", 3), ("http2", 1)]);
        let counts = [&tally.taken, &tally.sent, &tally.hits, &tally.misses, &tally.unpacked, &tally.packed];
        assert_eq!(counts.map(Count::get), [12, 20, 1, 1, 100, 40]);
        assert_eq!([&tally.retried, &tally.gave_up, &tally.vouched].map(Count::get), [1, 1, 1]);
        assert_eq!((tally.began.read().count(), tally.took().count(), tally.running()), (3, 4, 0));
    }

    #[test]
    fn how_long_most_took_is_told_from_how_many_took_how_long() {
        let clock = Clock::default();
        assert!(clock.read().share(0.5).abs() < f64::EPSILON && clock.read().average().abs() < f64::EPSILON);
        (0..90).for_each(|_| clock.add(Duration::from_millis(7)));
        (0..10).for_each(|_| clock.add(Duration::from_millis(400)));
        let read = clock.read();
        assert!((read.average() - 46.3).abs() < 0.01, "{}", read.average());
        assert!((5.0..=10.0).contains(&read.share(0.5)), "{}", read.share(0.5));
        assert!((250.0..=500.0).contains(&read.share(0.95)), "{}", read.share(0.95));
        clock.add(Duration::from_millis(1));
        clock.add(Duration::from_secs(60));
        assert_eq!((clock.read().within.first().copied(), clock.read().within.last().copied()), (Some(1), Some(1)));
        assert!((clock.read().share(1.0) - 10_000.0).abs() < f64::EPSILON);
    }
}
