// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Looks over what all requests together were like, when the operator wants
//! that: whether more fail or take longer than is usual, whether a client does
//! nothing but try, and whether several do the same.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use gateon_proto::v1::GlobalConfig;

use super::conduct::Fault;
use super::control::Control;
use super::throng::Counts;
use crate::domain::audit;
use crate::domain::network::client;
use crate::domain::tally::Read;
use crate::domain::threat::{Finding, Outcome, Severity, Sighting};
use crate::domain::unusual::{Hour, Ills, Minute, Step, TRAIL, Verdict, Watch, is_mostly_ill, judge};

/// How many clients are kept an eye on.
const WATCHED: usize = 10_000;
/// How long a minute is.
const MINUTE: Duration = Duration::from_secs(60);
/// How long it is remembered who went where.
const TRAILS: Duration = Duration::from_secs(600);
/// How long a round is when nobody says, in seconds, and at the least.
const ROUND: (i32, i32) = (60, 10);
/// How many clients that go the same way are no accident, and how many of
/// them are remembered.
const BAND: (usize, usize) = (4, 64);
/// How many ways are remembered.
const WAYS: usize = 1_024;
/// How many of them are named.
const NAMED: usize = 10;
/// What a guesser's reputation loses.
const COST: f64 = 25.0;
/// The first status that is the server's fault.
const FAILED: usize = 500;

/// All there has been since the start, at one time.
#[derive(Clone, Copy, Debug)]
struct Total {
    at: Instant,
    errors: u64,
    took: Read,
}

/// Who went which way.
#[derive(Debug, Default)]
struct Ways {
    began: Option<Instant>,
    steps: HashMap<IpAddr, Vec<u64>>,
    bands: HashMap<Vec<u64>, HashSet<IpAddr>>,
}

#[derive(Debug, Default)]
struct State {
    /// What each client did in this round.
    clients: HashMap<IpAddr, (u64, Ills)>,
    began: Option<Instant>,
    before: Option<Total>,
    hour: Hour,
    ways: Ways,
}

/// What there is to look over.
#[derive(Debug, Default)]
pub(super) struct Unusual(Mutex<State>);

/// Whether it is looked who goes the same way.
fn has_ways(config: &GlobalConfig) -> bool {
    let of = config.security_advanced.as_ref().and_then(|advanced| advanced.behavioral.as_ref());
    of.is_some_and(|of| of.enabled && of.enable_sequence_validation)
}

/// What is looked for by these settings: what is unusual, and who goes the
/// same way.
fn wanted(config: &GlobalConfig) -> (Option<Watch>, bool) {
    (config.anomaly_detection.as_ref().and_then(Watch::of), has_ways(config))
}

/// Whether something that began then is over.
fn is_over(began: Option<Instant>, now: Instant, after: Duration) -> bool {
    began.is_none_or(|began| now.saturating_duration_since(began) >= after)
}

impl State {
    fn add(&mut self, counts: &Counts) {
        for (ip, sums) in &counts.clients {
            if let Some((requests, _)) = self.client(*ip) {
                *requests = requests.saturating_add(sums.requests);
            }
        }
        for (ip, more) in &counts.ills {
            if let Some((_, ills)) = self.client(*ip) {
                ills.add(more);
            }
            let ip = client(*ip);
            if self.ways.steps.len() < WATCHED || self.ways.steps.contains_key(&ip) {
                let steps = self.ways.steps.entry(ip).or_default();
                let new = more.paths.iter().filter(|path| !steps.contains(path)).copied().collect::<Vec<_>>();
                let room = TRAIL.saturating_sub(steps.len());
                steps.extend(new.into_iter().take(room));
            }
        }
    }

    /// Where there is no room, who did nothing wrong is forgotten first.
    fn client(&mut self, ip: IpAddr) -> Option<&mut (u64, Ills)> {
        let ip = client(ip);
        if self.clients.len() >= WATCHED && !self.clients.contains_key(&ip) {
            self.clients.retain(|_, (_, ills)| ills.count() > 0);
            if self.clients.len() >= WATCHED {
                return None;
            }
        }
        Some(self.clients.entry(ip).or_default())
    }
}

impl Ways {
    /// The ways that several went of whom most got nowhere. Each is told once.
    fn bands(&mut self, clients: &HashMap<IpAddr, (u64, Ills)>, now: Instant) -> Vec<Vec<IpAddr>> {
        if is_over(self.began, now, TRAILS) {
            *self = Self { began: Some(now), ..Self::default() };
            return Vec::new();
        }
        let mut found = Vec::new();
        for (ip, (requests, ills)) in clients {
            let Some(steps) = self.steps.get(ip).filter(|steps| steps.len() == TRAIL && is_mostly_ill(ills, *requests)) else {
                continue;
            };
            if self.bands.len() >= WAYS && !self.bands.contains_key(steps) {
                continue;
            }
            let band = self.bands.entry(steps.clone()).or_default();
            if band.len() < BAND.1 && band.insert(*ip) && band.len() == BAND.0 {
                found.push(steps.clone());
            }
        }
        // Others of the same round belong to it as well.
        let named = |steps| self.bands.get(&steps).map(|band| band.iter().copied().collect::<Vec<_>>());
        found.into_iter().filter_map(named).collect()
    }
}

/// What several did together.
fn together(mut band: Vec<IpAddr>) -> Finding {
    band.sort_unstable();
    let named: Vec<_> = band.iter().take(NAMED).map(IpAddr::to_string).collect();
    Finding {
        kind: "coordinated_attack".into(),
        category: "scan".into(),
        severity: Severity::High,
        score: 100.0,
        details: format!(
            "{} clients asked for the same {TRAIL} addresses in the same order, and most of what they asked for got them \
             nowhere: {}",
            band.len(),
            named.join(", ")
        ),
        advice: "Look at what they asked for, and block them if nobody should.".into(),
        ..Finding::default()
    }
}

fn advice(kind: &str) -> &'static str {
    match kind {
        "brute_force_attempt" => "Have accounts ask for a second factor, and put a rate limit on the route where people sign in.",
        "exploit_scan" => "Block the client if it goes on.",
        "security_scan" => "Block the client if nobody you know sent this.",
        "error_rate_spike" => "Look at the services behind the routes that fail.",
        _ => "Look at which service has become slow.",
    }
}

impl Control {
    fn unusual(&self) -> MutexGuard<'_, State> {
        self.found.unusual.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A core has counted this.
    pub(super) fn watch(&self, counts: &Counts) {
        if wanted(&self.config()) != (None, false) {
            self.unusual().add(counts);
        }
    }

    fn total(&self, at: Instant) -> Total {
        let (mut errors, mut took) = (0, Read::default());
        for served in self.plan().entries() {
            errors += served.all.statuses().range(FAILED..).map(|(_, count)| count).sum::<u64>();
            took.add(&served.all.took());
        }
        Total { at, errors, took }
    }

    /// Looks over what has come since the last time.
    pub fn tend_unusual(&self, now: Instant) {
        let config = self.config();
        let (watch, has_ways) = wanted(&config);
        if (watch, has_ways) == (None, false) {
            *self.unusual() = State::default();
            return;
        }
        if let Some(watch) = &watch {
            self.compare(watch, now).into_iter().for_each(|verdict| self.tell(None, verdict));
        }
        let round = config.anomaly_detection.as_ref().map_or(0, |of| of.check_interval_seconds);
        let round = if round > 0 { round.max(ROUND.1) } else { ROUND.0 };
        let (clients, bands) = {
            let mut state = self.unusual();
            if !is_over(state.began, now, Duration::from_secs(u64::from(round.unsigned_abs()))) {
                return;
            }
            let is_first = state.began.replace(now).is_none();
            let clients = std::mem::take(&mut state.clients);
            if is_first {
                state.ways.began = Some(now);
                state.clients = clients;
                return;
            }
            let bands = if has_ways { state.ways.bands(&clients, now) } else { Vec::new() };
            (clients, bands)
        };
        for (ip, (requests, ills)) in clients {
            watch.iter().filter_map(|watch| judge(watch, requests, &ills)).for_each(|verdict| self.tell(Some(ip), verdict));
        }
        bands.into_iter().for_each(|band| self.find_unusual(None, together(band)));
    }

    /// Compares the last minute with the ones before, once it is over.
    fn compare(&self, watch: &Watch, now: Instant) -> Vec<Verdict> {
        if !is_over(self.unusual().before.map(|before| before.at), now, MINUTE) {
            return Vec::new();
        }
        let total = self.total(now);
        let mut state = self.unusual();
        let Some(before) = state.before.replace(total) else { return Vec::new() };
        let took = total.took.since(&before.took);
        let minute = Minute {
            seconds: now.saturating_duration_since(before.at).as_secs_f64(),
            requests: took.count(),
            errors: total.errors.saturating_sub(before.errors),
            took,
        };
        state.hour.add(minute, watch)
    }

    /// Says what was found of a client, or of all, and does what follows.
    fn tell(&self, ip: Option<IpAddr>, verdict: Verdict) {
        let Verdict { kind: (kind, category), severity, score, details, step } = verdict;
        let outcome = match (ip, step) {
            (Some(ip), Step::TurnAway) if self.turn_away_guesser(ip, category, &details) => Outcome::Blocked,
            (Some(ip), Step::TurnAway | Step::Burden) => {
                self.burden(ip, Fault::Unusual, COST);
                Outcome::Detected
            }
            _ => Outcome::Detected,
        };
        let (kind, category, advice) = (kind.into(), category.into(), advice(kind).into());
        self.find_unusual(ip, Finding { kind, category, severity, score, details, advice, outcome, ..Finding::default() });
    }

    /// Keeps something that was found in no single request.
    pub(super) fn find_unusual(&self, ip: Option<IpAddr>, finding: Finding) {
        self.witness(finding, (ip, ""), |finding| Sighting {
            finding,
            client: ip,
            print: String::new(),
            route: String::new(),
            method: String::new(),
            uri: String::new(),
            agent: String::new(),
            headers: String::new(),
            reputation: ip.map_or(100.0, |ip| 100.0 - self.threat(ip)),
            at: audit::now(),
        });
    }
}
