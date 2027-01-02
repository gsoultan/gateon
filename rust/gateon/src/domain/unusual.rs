// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is unusual: in all of the traffic, and in what one client does.
//!
//! Everything here is a judgement about many requests, each of which was
//! answered already. So it asks for a lot before it says anything, and for
//! more before somebody is turned away for it.

use std::collections::VecDeque;

use gateon_proto::v1::AnomalyDetectionConfig;

use super::tally::Read;
use super::threat::Severity;

/// How many minutes are compared, and how many of them are now.
const MINUTES: (usize, usize) = (60, 5);
/// How many minutes there have to be before anything is usual.
const LEARNED: usize = 10;
/// How many refused credentials make a guesser. Fewer are a person who has
/// forgotten a password.
pub const GUESSES: u32 = 10;
/// The score from which a client is told of when nobody says.
const THRESHOLD: f64 = 15.0;
/// How many paths a client is remembered by that had nothing for it.
pub const PATHS: usize = 100;
/// How many of those, in their order, show that two do the same.
pub const TRAIL: usize = 5;

/// A kind of finding, and its family.
pub type Kind = (&'static str, &'static str);

/// What is looked for, and how closely.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Watch {
    /// Between 0, which finds nothing, and 1.
    pub sensitivity: f64,
    /// The score from which a client is told of.
    pub threshold: f64,
    /// Whether guessers of passwords are looked for.
    pub has_guesses: bool,
    /// Whether clients that attack again and again are.
    pub has_attacks: bool,
}

impl Watch {
    /// What the settings ask for, when they do.
    pub fn of(config: &AnomalyDetectionConfig) -> Option<Self> {
        let threshold = config.security_threat_threshold;
        config.enabled.then_some(Self {
            sensitivity: config.sensitivity,
            threshold: if threshold > 0.0 { threshold } else { THRESHOLD },
            has_guesses: config.enable_brute_force_detection,
            has_attacks: config.enable_exploit_detection,
        })
    }
}

/// What one client did that got it nowhere.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ills {
    /// Credentials that were refused.
    pub refused: u32,
    /// Requests that were refused as attacks.
    pub attacks: u32,
    /// Requests for what does not exist.
    pub lost: u32,
    /// The different paths of all those, in their order and as hashes.
    pub paths: Vec<u64>,
}

impl Ills {
    /// How many there were.
    pub fn count(&self) -> u32 {
        self.refused.saturating_add(self.attacks).saturating_add(self.lost)
    }

    /// One more path, unless it is known or there are `most`.
    pub fn went(&mut self, path: u64, most: usize) {
        if self.paths.len() < most && !self.paths.contains(&path) {
            self.paths.push(path);
        }
    }

    /// Adds what the client did after that.
    pub fn add(&mut self, more: &Self) {
        self.refused = self.refused.saturating_add(more.refused);
        self.attacks = self.attacks.saturating_add(more.attacks);
        self.lost = self.lost.saturating_add(more.lost);
        more.paths.iter().for_each(|path| self.went(*path, PATHS));
    }
}

/// What is to be said of a client.
#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    /// What it does.
    pub kind: Kind,
    /// How bad that is.
    pub severity: Severity,
    /// The same as a number, up to 100.
    pub score: f64,
    /// Why, for a person.
    pub details: String,
    /// What follows for the client.
    pub step: Step,
}

/// What follows for a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing: it may be many people, or one with a bad day.
    None,
    /// It is trusted less.
    Burden,
    /// It is turned away for a while.
    TurnAway,
}

/// Whether most of what a client asked for got it nowhere.
pub fn is_mostly_ill(ills: &Ills, requests: u64) -> bool {
    u64::from(ills.count()).saturating_mul(2) >= requests.max(1)
}

/// Judges what a client did in one round.
pub fn judge(watch: &Watch, requests: u64, ills: &Ills) -> Option<Verdict> {
    #[expect(clippy::cast_precision_loss, reason = "only shares of it are used")]
    let all = requests.max(u64::from(ills.count())).max(1) as f64;
    guesses(watch, all, ills).or_else(|| attacks(watch, all, ills)).or_else(|| scan(watch, all, ills))
}

fn guesses(watch: &Watch, all: f64, ills: &Ills) -> Option<Verdict> {
    let share = f64::from(ills.refused) / all;
    if !watch.has_guesses || all < 10.0 || ills.refused <= 5 || share <= 0.375 / watch.sensitivity {
        return None;
    }
    let (severity, step) = match ills.refused {
        GUESSES.. if share > 0.8 => (Severity::Critical, Step::TurnAway),
        GUESSES.. => (Severity::High, Step::Burden),
        _ => (Severity::Medium, Step::None),
    };
    let details = format!("{} of {all} requests were sign-ins with credentials that are not right", ills.refused);
    Some(Verdict { kind: ("brute_force_attempt", "brute_force"), severity, score: (share * 100.0).min(100.0), details, step })
}

fn attacks(watch: &Watch, all: f64, ills: &Ills) -> Option<Verdict> {
    let (count, least) = (f64::from(ills.attacks), 5.0 / watch.sensitivity);
    let share = count / all;
    let is_scan = share > 0.1 / watch.sensitivity && count > least;
    if !watch.has_attacks || !(is_scan || count > least * 10.0) {
        return None;
    }
    let kind = ("exploit_scan", "exploit_scanning");
    let details = format!("{count} of {all} requests were refused as attacks");
    Some(if !is_scan {
        // An office, or a provider with one address for many: each attack was
        // refused, and the others did nothing.
        let details = format!("{details}: one of many who share an address, rather than all of them");
        Verdict { kind, severity: Severity::High, score: 70.0, details, step: Step::None }
    } else if share > 0.5 && count > least * 5.0 {
        Verdict { kind, severity: Severity::Critical, score: (count * 10.0).min(100.0), details, step: Step::TurnAway }
    } else {
        // Each of them has cost it its reputation already.
        Verdict { kind, severity: Severity::High, score: (count * 5.0).min(100.0), details, step: Step::None }
    })
}

/// Somebody who tries many doors, most of which do not exist. A point for
/// each, two for a credential that is not right, five for an attack.
fn scan(watch: &Watch, all: f64, ills: &Ills) -> Option<Verdict> {
    let ill = f64::from(ills.count());
    let paths = f64::from(u32::try_from(ills.paths.len()).unwrap_or(u32::MAX));
    let score = f64::from(ills.lost).min(paths) + 2.0 * f64::from(ills.refused) + 5.0 * f64::from(ills.attacks);
    if watch.sensitivity <= 0.0 || ill * 2.0 < all || score < watch.threshold {
        return None;
    }
    let severity = match score / watch.threshold {
        4.0.. => Severity::High,
        2.0.. => Severity::Medium,
        _ => Severity::Low,
    };
    let details = format!(
        "{ill} of {all} requests got nowhere: {} for what does not exist, {} with credentials that are not right and {} that \
         were refused as attacks, for {paths} different addresses",
        ills.lost, ills.refused, ills.attacks
    );
    Some(Verdict { kind: ("security_scan", "scan"), severity, score: score.min(100.0), details, step: Step::None })
}

/// All of the traffic in one minute, or so.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Minute {
    /// How long it was, in seconds.
    pub seconds: f64,
    /// The requests that were over in it.
    pub requests: u64,
    /// Those of them that failed in a backend, or for want of one.
    pub errors: u64,
    /// How long they took.
    pub took: Read,
}

/// The last hour.
#[derive(Debug, Default)]
pub struct Hour {
    minutes: VecDeque<Minute>,
    /// What is unusual already, and was told: the errors, and the times.
    told: [bool; 2],
}

/// How far `now` is from what was usual, in standard deviations.
fn distance(now: f64, before: &[f64], least: impl Fn(f64) -> f64) -> Option<(f64, f64)> {
    let count = f64::from(u32::try_from(before.len()).ok()?);
    if before.len() < LEARNED {
        return None;
    }
    let mean = before.iter().sum::<f64>() / count;
    let spread = (before.iter().map(|one| (one - mean).powi(2)).sum::<f64>() / (count - 1.0)).sqrt();
    Some(((now - mean) / spread.max(least(mean)), mean))
}

#[expect(clippy::cast_precision_loss, reason = "no gateway has so many requests in an hour")]
impl Hour {
    /// A minute is over. Returns what has become unusual with it; what stays
    /// so is told once.
    pub fn add(&mut self, minute: Minute, watch: &Watch) -> Vec<Verdict> {
        self.minutes.push_back(minute);
        if self.minutes.len() > MINUTES.0 {
            self.minutes.pop_front();
        }
        let all: Vec<Minute> = self.minutes.iter().copied().collect();
        let (before, now) = all.split_at(all.len().saturating_sub(MINUTES.1));
        let mut sum = Minute::default();
        for one in now {
            (sum.seconds, sum.requests, sum.errors) =
                (sum.seconds + one.seconds, sum.requests + one.requests, sum.errors + one.errors);
            sum.took.add(&one.took);
        }
        let enough = 3.0 / watch.sensitivity;
        let found = [Self::errors(before, &sum, enough), Self::times(before, &sum, enough)];
        let is_known = std::mem::replace(&mut self.told, found.each_ref().map(Option::is_some));
        found.into_iter().zip(is_known).filter_map(|(found, is_known)| found.filter(|_| !is_known)).collect()
    }

    fn errors(before: &[Minute], now: &Minute, enough: f64) -> Option<Verdict> {
        // A few are no trouble, nor are those that hardly anybody sees.
        if now.errors < 30 || now.errors.saturating_mul(20) < now.requests {
            return None;
        }
        let rate = |of: &Minute| of.errors as f64 / of.seconds.max(1.0);
        let rates: Vec<f64> = before.iter().filter(|one| one.requests > 0).map(rate).collect();
        // One in a minute is as little as there can be.
        let (distance, usual) = distance(rate(now), &rates, |_| 1.0 / 60.0).filter(|(distance, _)| *distance > enough)?;
        Some(Verdict {
            kind: ("error_rate_spike", "service_instability"),
            severity: Severity::High,
            score: (distance * 20.0).min(100.0),
            details: format!(
                "{} of {} requests of the last minutes failed with a status of 500 or more: {:.2} in a second, where {usual:.2} \
                 are usual",
                now.errors,
                now.requests,
                rate(now)
            ),
            step: Step::None,
        })
    }

    fn times(before: &[Minute], now: &Minute, enough: f64) -> Option<Verdict> {
        let slowest = now.took.share(0.99);
        if now.took.count() < 100 || slowest <= 500.0 {
            return None;
        }
        let times: Vec<f64> = before.iter().filter(|one| one.took.count() >= 20).map(|one| one.took.share(0.99)).collect();
        let (distance, usual) = distance(slowest, &times, |mean| (mean / 10.0).max(50.0))?;
        (distance > enough && slowest >= usual * 2.0).then(|| Verdict {
            kind: ("latency_spike", "latency_spike"),
            severity: Severity::Medium,
            score: (distance * 25.0).min(100.0),
            details: format!("One request in a hundred takes {slowest:.0} ms or longer, where {usual:.0} ms are usual"),
            step: Step::None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HALF: Watch = Watch { sensitivity: 0.5, threshold: 15.0, has_guesses: true, has_attacks: true };

    fn ills(refused: u32, attacks: u32, lost: u32) -> Ills {
        Ills { refused, attacks, lost, paths: (0..u64::from(lost)).collect() }
    }

    fn said(watch: &Watch, requests: u64, ills: &Ills) -> Option<(&'static str, Step)> {
        judge(watch, requests, ills).map(|verdict| (verdict.kind.0, verdict.step))
    }

    #[test]
    fn only_who_does_it_again_and_again_is_told_of_and_fewer_are_turned_away() {
        for (requests, of, wanted) in [
            (20, ills(20, 0, 0), Some(("brute_force_attempt", Step::TurnAway))),
            (25, ills(20, 0, 0), Some(("brute_force_attempt", Step::Burden))),
            // Somebody has forgotten a password.
            (10, ills(9, 0, 0), Some(("brute_force_attempt", Step::None))),
            (5, ills(5, 0, 0), None),
            // An office where many sign in.
            (200, ills(20, 0, 0), None),
            (60, ills(0, 60, 0), Some(("exploit_scan", Step::TurnAway))),
            (60, ills(0, 20, 0), Some(("exploit_scan", Step::None))),
            (10_000, ills(0, 101, 0), Some(("exploit_scan", Step::None))),
            (10_000, ills(0, 100, 0), None),
            (30, ills(0, 0, 20), Some(("security_scan", Step::None))),
            (30, ills(0, 0, 14), None),
            // A crawler that follows a few old links.
            (100, ills(0, 0, 49), None),
            (3, ills(0, 3, 0), Some(("security_scan", Step::None))),
        ] {
            assert_eq!(said(&HALF, requests, &of), wanted, "{requests} {of:?}");
        }
        // An application that asks for one thing that is gone, for ever.
        assert_eq!(said(&HALF, 500, &Ills { lost: 500, paths: vec![1], ..Ills::default() }), None);
    }

    #[test]
    fn the_settings_say_how_closely_it_is_looked() {
        let off = Watch { sensitivity: 0.0, ..HALF };
        for of in [ills(50, 0, 0), ills(0, 500, 0), ills(0, 0, 100)] {
            assert!(judge(&HALF, 1, &of).is_some() && judge(&off, 1, &of).is_none(), "{of:?}");
        }
        let (most, strict) = (Watch { sensitivity: 1.0, ..HALF }, Watch { threshold: 21.0, ..HALF });
        assert_eq!(said(&most, 40, &ills(18, 0, 0)).map(|(kind, _)| kind), Some("brute_force_attempt"));
        assert_eq!(said(&HALF, 40, &ills(18, 0, 0)), None);
        assert_eq!(said(&most, 10, &ills(5, 0, 0)), None, "five wrong passwords are somebody's own");
        assert_eq!(said(&strict, 20, &ills(0, 0, 20)), None);
        let none = Watch { has_guesses: false, has_attacks: false, ..HALF };
        assert_eq!(said(&none, 20, &ills(20, 0, 0)).map(|(kind, _)| kind), Some("security_scan"));
        let config = AnomalyDetectionConfig { enabled: true, sensitivity: 0.5, ..<_>::default() };
        assert_eq!(Watch::of(&config).map(|watch| watch.threshold), Some(THRESHOLD));
        assert_eq!(Watch::of(&AnomalyDetectionConfig::default()), None);
    }

    /// A minute in which so many of 600 requests failed, and all took about so
    /// long.
    fn minute(errors: u64, millis: u32) -> Minute {
        let at = super::super::tally::WITHIN.iter().position(|most| millis <= *most).unwrap_or(0);
        let mut took = Read::default();
        took.within.iter_mut().skip(at).take(1).for_each(|count| *count = 600);
        Minute { seconds: 60.0, requests: 600, errors, took }
    }

    fn kinds(hour: &mut Hour, minutes: usize, of: Minute) -> Vec<&'static str> {
        (0..minutes).flat_map(|_| hour.add(of, &HALF)).map(|verdict| verdict.kind.0).collect()
    }

    #[test]
    fn what_was_never_so_is_told_once_until_it_is_over() {
        let mut hour = Hour::default();
        assert!(kinds(&mut hour, 14, minute(400, 40)).is_empty(), "nothing is usual yet");
        let mut young = Hour::default();
        assert!(kinds(&mut young, 7, minute(6, 40)).is_empty());
        assert!(kinds(&mut young, 2, minute(400, 2_000)).is_empty(), "seven minutes are not enough to know it");
        let mut hour = Hour::default();
        assert!(kinds(&mut hour, 30, minute(1, 40)).is_empty());
        assert_eq!(kinds(&mut hour, 5, minute(300, 40)), ["error_rate_spike"]);
        assert!(kinds(&mut hour, 20, minute(1, 40)).is_empty());
        assert_eq!(kinds(&mut hour, 5, minute(1, 2_000)), ["latency_spike"]);
        assert!(kinds(&mut hour, 60, minute(1, 40)).is_empty());
        assert_eq!(kinds(&mut hour, 5, minute(300, 2_000)), ["error_rate_spike", "latency_spike"]);
        assert_eq!(hour.minutes.len(), MINUTES.0);
        // Fewer than one in twenty, and a service that is always so.
        let mut hour = Hour::default();
        assert!(kinds(&mut hour, 30, minute(1, 40)).is_empty() && kinds(&mut hour, 5, minute(29, 40)).is_empty());
        let mut hour = Hour::default();
        assert!(kinds(&mut hour, 60, minute(300, 2_000)).is_empty());
    }
}
