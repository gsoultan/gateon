// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What became of the traffic, in the numbers the dashboard draws.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use kinetio_http::json::ToJson;

use super::measures::{Keyed, Labeled};
use crate::domain::cause::{Cause, Stage};
use crate::domain::tally::{Fate, Read, Tally};
use crate::domain::threat::Outcome;
use crate::usecase::{Mark, Measures, Memory, Plan};

/// The first status that is the gateway's or the backend's fault.
const FAULT: usize = 500;

#[expect(clippy::cast_precision_loss, reason = "a share of a hundred")]
fn percent(part: u64, of: u64) -> f64 {
    if of == 0 { 0.0 } else { part as f64 * 100.0 / of as f64 }
}

/// The requests that came to all entrypoints, each counted once.
#[derive(Debug, Default)]
pub struct Flow {
    /// How many are over.
    pub requests: u64,
    /// How many of them failed.
    pub errors: u64,
    /// How many are not over.
    pub running: u64,
    /// The bytes of their bodies.
    pub taken: u64,
    /// Those of the answers.
    pub sent: u64,
    /// How long they took.
    pub took: Read,
}

fn errors(tally: &Tally) -> u64 {
    tally.statuses().range(FAULT..).map(|(_, count)| count).sum()
}

fn total(plan: &Plan, of: impl Fn(&Tally) -> u64) -> u64 {
    plan.entries().map(|entry| of(&entry.all)).sum()
}

impl From<&Plan> for Flow {
    fn from(plan: &Plan) -> Self {
        let mut took = Read::default();
        plan.entries().for_each(|entry| took.add(&entry.all.took()));
        Self {
            requests: took.count(),
            errors: total(plan, errors),
            running: total(plan, Tally::running),
            taken: total(plan, |of| of.taken.get()),
            sent: total(plan, |of| of.sent.get()),
            took,
        }
    }
}

impl Flow {
    /// How many of a hundred failed.
    pub fn error_rate(&self) -> f64 {
        percent(self.errors, self.requests)
    }
}

/// How many did not get what they asked for, and for this reason.
pub fn refused_for(plan: &Plan, cause: Cause) -> u64 {
    total(plan, |of| of.causes().filter(|(one, _)| *one == cause).map(|(_, count)| count).sum())
}

/// How many requests the backends are working on.
pub fn connections(plan: &Plan) -> u64 {
    plan.pools().flat_map(|pool| &pool.backends).map(|backend| u64::from(backend.open.load(Ordering::Relaxed))).sum()
}

/// How many breakers are open, and how many try whether they can close.
pub fn breakers(plan: &Plan) -> (usize, u64) {
    let states =
        plan.links().filter_map(|(_, link)| if let Memory::Breaker(one) = &link.memory { Some(one.state()) } else { None });
    states.fold((0, 0), |(open, trying), state| match state {
        "open" => (open + 1, trying),
        "half-open" => (open, trying + 1),
        _ => (open, trying),
    })
}

/// A name and how often it was there, for a whole number of times.
fn labeled(label: impl Into<String>, count: u64) -> Labeled {
    Labeled { label: label.into(), value: i64::try_from(count).unwrap_or(i64::MAX) }
}

/// Every name with its sum, the largest first.
fn summed<K: Ord + Into<String>>(all: impl Iterator<Item = (K, u64)>) -> Vec<Labeled> {
    let mut sums = BTreeMap::new();
    all.for_each(|(name, count)| *sums.entry(name).or_insert(0) += count);
    let mut all: Vec<_> = sums.into_iter().filter(|(_, count)| *count > 0).map(|(name, count)| labeled(name, count)).collect();
    all.sort_by_key(|one| std::cmp::Reverse(one.value));
    all
}

/// The protocols the requests came in.
pub fn protocols(plan: &Plan) -> Vec<Labeled> {
    summed(plan.entries().flat_map(|entry| entry.all.protocols()))
}

/// The requests of one route.
#[derive(ToJson)]
pub struct Routed {
    route: String,
    service: String,
    requests: u64,
    errors: u64,
    #[json(rename = "errorRate")]
    error_rate: f64,
    #[json(rename = "avgLatencyMs")]
    average: f64,
    #[json(rename = "inFlight")]
    running: u64,
    #[json(rename = "bytesIn")]
    taken: u64,
    #[json(rename = "bytesOut")]
    sent: u64,
    #[json(rename = "statusCodes")]
    statuses: Keyed<u64>,
    failures: Vec<Labeled>,
}

/// The routes that had requests, with the service each leads to.
pub fn routed(plan: &Plan) -> Vec<Routed> {
    let one = |(route, service, tally): (&str, &str, &Tally)| {
        let (took, errors) = (tally.took(), errors(tally));
        Routed {
            route: route.to_owned(),
            service: service.to_owned(),
            requests: took.count(),
            errors,
            error_rate: percent(errors, took.count()),
            average: took.average(),
            running: tally.running(),
            taken: tally.taken.get(),
            sent: tally.sent.get(),
            statuses: Keyed(tally.statuses().into_iter().map(|(status, count)| (status.to_string(), count)).collect()),
            failures: summed(tally.causes().map(|(cause, count)| (cause.reason(), count))),
        }
    };
    plan.tallies().map(one).filter(|one| one.requests + one.running > 0).collect()
}

/// What became of every request, each counted once: those that came are those
/// that were let on, refused and answered.
#[derive(ToJson)]
pub struct Funnel {
    #[json(rename = "httpIngress")]
    came: u64,
    #[json(rename = "wafBlocked")]
    firewall: u64,
    #[json(rename = "fastPathBlocked")]
    fast: u64,
    #[json(rename = "rateLimited")]
    rate: u64,
    #[json(rename = "geoipBlocked")]
    countries: u64,
    #[json(rename = "authFailures")]
    auth: u64,
    #[json(rename = "turnstileFailures")]
    turnstile: u64,
    #[json(rename = "hmacFailures")]
    signature: u64,
    #[json(rename = "botBlocked")]
    bots: u64,
    #[json(rename = "fileSecurityBlocked")]
    uploads: u64,
    #[json(rename = "deceptionBlocked")]
    deception: u64,
    #[json(rename = "mitigationBlocked")]
    mitigation: u64,
    #[json(rename = "advancedSecurityBlocked")]
    checks: u64,
    #[json(rename = "otherRefused")]
    other: u64,
    refused: u64,
    answered: u64,
    #[json(rename = "totalMitigated")]
    mitigated: u64,
    allowed: u64,
    #[json(rename = "serverErrors")]
    errors: u64,
    #[json(rename = "xdpPacketsDropped")]
    dropped: u64,
}

impl From<&Measures> for Funnel {
    fn from(of: &Measures) -> Self {
        let plan = &*of.plan;
        let fate = |fate| total(plan, |of| of.fate(fate));
        let stage = |stage| total(plan, |of| of.stage(stage));
        let (allowed, refused, answered) = (fate(Fate::Forwarded), fate(Fate::Refused), fate(Fate::Answered));
        let mut all = Self {
            came: allowed + refused + answered,
            firewall: stage(Stage::Firewall),
            fast: 0,
            rate: stage(Stage::Rate),
            countries: stage(Stage::Countries),
            auth: stage(Stage::Auth),
            turnstile: stage(Stage::Turnstile),
            signature: stage(Stage::Signature),
            bots: stage(Stage::Bots),
            uploads: stage(Stage::Uploads),
            deception: stage(Stage::Deception),
            mitigation: stage(Stage::Mitigation),
            checks: stage(Stage::Checks),
            other: 0,
            refused,
            answered,
            mitigated: refused,
            allowed,
            errors: total(plan, errors),
            dropped: of.drops.iter().map(|(_, packets)| packets).sum(),
        };
        let told = [all.firewall, all.rate, all.countries, all.auth, all.turnstile, all.signature, all.bots, all.uploads];
        let told = told.iter().sum::<u64>() + all.deception + all.mitigation + all.checks;
        // One may end while the others are read.
        all.other = refused.saturating_sub(told);
        all
    }
}

/// What the middlewares did.
#[derive(ToJson)]
pub struct Middlewares {
    #[json(rename = "rateLimitRejected")]
    rate: Vec<Labeled>,
    #[json(rename = "wafBlocked")]
    blocked: Vec<Labeled>,
    #[json(rename = "wafWouldBlock")]
    would_block: Vec<Labeled>,
    #[json(rename = "authFailures")]
    auth: Vec<Labeled>,
    #[json(rename = "geoipBlocked")]
    countries: Vec<Labeled>,
    #[json(rename = "mitigatedThreats")]
    mitigated: Vec<Labeled>,
    #[json(rename = "botMitigations")]
    bots: Vec<Labeled>,
    #[json(rename = "cacheHits")]
    hits: u64,
    #[json(rename = "cacheMisses")]
    misses: u64,
    #[json(rename = "cacheHitRate")]
    hit_rate: f64,
    #[json(rename = "compressBytesIn")]
    unpacked: u64,
    #[json(rename = "compressBytesOut")]
    packed: u64,
    #[json(rename = "compressionRatio")]
    ratio: f64,
    #[json(rename = "turnstilePass")]
    passed: u64,
    #[json(rename = "turnstileFail")]
    failed: u64,
    #[json(rename = "hmacFailures")]
    unsigned: u64,
    #[json(rename = "retriesSuccess")]
    retried: u64,
    #[json(rename = "retriesFailure")]
    gave_up: u64,
    #[json(rename = "ebpfDroppedPackets")]
    dropped: Vec<Labeled>,
    #[json(rename = "configReloads")]
    reloads: u64,
    #[json(rename = "cacheInvalidations")]
    invalidations: u64,
}

/// The rule of a firewall that decided what was found.
pub fn rule(mark: &Mark) -> Option<String> {
    mark.rule.map(|rule| rule.to_string())
}

/// The country that did.
pub fn country(mark: &Mark) -> Option<String> {
    mark.country.map(|code| String::from_utf8_lossy(&code).into_owned())
}

impl From<&Measures> for Middlewares {
    fn from(of: &Measures) -> Self {
        let plan = &*of.plan;
        let causes = |stage: Stage| {
            let all = plan.entries().flat_map(|entry| entry.all.causes()).filter(move |(cause, _)| cause.stage() == stage);
            summed(all.filter_map(|(cause, count)| Some((cause.series()?.2, count))))
        };
        let marks = |outcome: Outcome, name: fn(&Mark) -> Option<String>| {
            let those = of.marks.iter().filter(move |(mark, _)| mark.outcome == outcome);
            summed(those.filter_map(|(mark, count)| Some((name(mark)?, *count))))
        };
        let all = |count: fn(&Tally) -> u64| total(plan, count);
        let (hits, misses) = (all(|of| of.hits.get()), all(|of| of.misses.get()));
        let (unpacked, packed) = (all(|of| of.unpacked.get()), all(|of| of.packed.get()));
        Self {
            rate: causes(Stage::Rate),
            blocked: marks(Outcome::Blocked, rule),
            would_block: marks(Outcome::Detected, rule),
            auth: causes(Stage::Auth),
            countries: marks(Outcome::Blocked, |mark| {
                country(mark).or_else(|| (mark.kind == "geoip_block").then(|| "XX".into()))
            }),
            mitigated: marks(Outcome::Blocked, |mark| Some(mark.category.to_string())),
            bots: marks(Outcome::Blocked, |mark| (mark.category == "bot").then(|| mark.kind.to_string())),
            hits,
            misses,
            hit_rate: percent(hits, hits + misses),
            unpacked,
            packed,
            ratio: percent(unpacked.saturating_sub(packed), unpacked),
            passed: all(|of| of.vouched.get()),
            failed: all(|of| of.stage(Stage::Turnstile)),
            unsigned: all(|of| of.stage(Stage::Signature)),
            retried: all(|of| of.retried.get()),
            gave_up: all(|of| of.gave_up.get()),
            dropped: summed(of.drops.iter().copied()),
            // What the traffic is served by is read anew after each change,
            // and with it whatever was worked out before.
            reloads: of.changes,
            invalidations: of.changes,
        }
    }
}
