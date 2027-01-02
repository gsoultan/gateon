// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who and what the traffic was about: the busiest paths, hosts, clients and
//! countries, and how much there was in each hour.
//!
//! Each core counts for itself and hands over what it has every few seconds,
//! so no request waits for another. What was handed over waits here until it
//! is written; the clients and countries are not written at all.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use beerus::Result;

use super::accounts::now;
use super::control::Control;
use crate::data::places::Places;
use crate::data::traffic::{HOSTS, PATHS, Place, Share, Traffic};
use crate::domain::ranked::{Ranked, Sums};
use crate::domain::unusual::Ills;

const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;
/// How long the paths and hosts are kept, in days, when nobody says.
const DAYS: i32 = 7;
/// How many days the history has at least, and at most.
const SHOWN: (i64, i64) = (2, 31);
/// How often what has come is written.
const WRITTEN: Duration = Duration::from_secs(30);
/// How often what is old is let go.
const RETIRING: Duration = Duration::from_secs(60 * 60);
/// How many clients, or hosts, are told apart, and how many paths of a day.
const MOST: (usize, usize) = (512, 2_048);
/// How many hours may wait for a database that is down.
const WAITING: usize = 48;
/// How many hosts are listed, and how many paths.
const LISTED: (usize, usize) = (200, 1_000);
/// How many are read for that: some that wait may move others up.
const MOST_READ: i64 = 2_048;

/// What one core has counted since it last said.
#[derive(Debug, Default)]
pub struct Counts {
    /// By host and path. What has no path is of others of that host.
    pub places: Vec<(Place, Sums)>,
    /// By client.
    pub clients: Vec<(IpAddr, Sums)>,
    /// Of clients that there was no room for.
    pub strangers: Sums,
    /// What got clients nowhere.
    pub ills: Vec<(IpAddr, Ills)>,
}

/// What waits to be written, of an hour or of a day.
type Waiting = BTreeMap<i64, Ranked<Place>>;

/// What has been handed over.
#[derive(Debug)]
struct Heard {
    hosts: Ranked<Place>,
    clients: Ranked<IpAddr>,
    /// Those of which it was not looked up yet where they are.
    unplaced: Ranked<IpAddr>,
    countries: BTreeMap<[u8; 2], (String, Sums)>,
    by_hour: Waiting,
    by_day: Waiting,
}

impl Default for Heard {
    fn default() -> Self {
        Self {
            hosts: Ranked::new(MOST.0),
            clients: Ranked::new(MOST.0),
            unplaced: Ranked::new(MOST.0),
            countries: BTreeMap::new(),
            by_hour: Waiting::new(),
            by_day: Waiting::new(),
        }
    }
}

/// What the database said last.
#[derive(Debug, Default)]
struct Told {
    hours: Vec<(i64, Sums)>,
    hosts: Option<Ranked<Place>>,
    /// When it was written and read, and when what was old was let go.
    done: Option<Instant>,
    retired: Option<Instant>,
}

/// All of it.
#[derive(Debug, Default)]
pub struct Throng {
    heard: Mutex<Heard>,
    /// Held while the database is written or read: what is being written is
    /// in neither place for those who do not wait.
    told: Mutex<Told>,
}

/// What the traffic was about.
#[derive(Debug, Default)]
pub struct Crowd {
    /// Each host since the start, the busiest first.
    pub hosts: Vec<(String, Sums)>,
    /// Each host in the last 24 hours.
    pub hosts_lately: Vec<(String, Sums)>,
    /// Each client since the start.
    pub clients: Vec<(IpAddr, Sums)>,
    /// Each country since the start, with its name.
    pub countries: Vec<(String, String, Sums)>,
    /// How much there was in each hour, by when it began.
    pub hours: Vec<(i64, Sums)>,
    /// How much there has been since midnight, in UTC.
    pub today: Sums,
}

fn sorted<K: Ord>(mut all: Vec<(K, Sums)>, most: usize) -> Vec<(K, Sums)> {
    all.sort_by(|(a, x), (b, y)| y.requests.cmp(&x.requests).then_with(|| a.cmp(b)));
    all.truncate(most);
    all
}

/// Those with the most requests, and those with the most bytes: a page shows
/// both.
fn busiest<K: Ord + Clone>(of: impl Iterator<Item = (K, Sums)>, most: usize) -> Vec<(K, Sums)> {
    let mut all: Vec<_> = of.collect();
    all.sort_by_key(|(_, sums)| Reverse(sums.bytes()));
    let large: Vec<_> = all.iter().take(most / 4).cloned().collect();
    let mut top = sorted(all, most);
    let missing: Vec<_> = large.into_iter().filter(|(key, _)| top.iter().all(|(known, _)| known != key)).collect();
    top.extend(missing);
    top
}

/// Adds what came to the hour or the day it came in. The first one is let go
/// when too many wait.
fn wait(waiting: &mut Waiting, (at, most): (i64, usize), add: impl FnOnce(&mut Ranked<Place>)) {
    add(waiting.entry(at).or_insert_with(|| Ranked::new(most)));
    if waiting.len() > WAITING {
        waiting.pop_first();
    }
}

impl Heard {
    fn add(&mut self, counts: Counts, at: i64) {
        let Counts { places, clients, strangers, .. } = counts;
        for (client, sums) in &clients {
            self.clients.add(client, *sums);
            self.unplaced.add(client, *sums);
        }
        self.clients.others += strangers;
        if places.is_empty() {
            return;
        }
        let others = |ranked: &mut Ranked<Place>, place: &Place, sums: Sums| {
            if place.0.is_empty() { ranked.others += sums } else { ranked.add(place, sums) }
        };
        let hosts: Vec<(Place, Sums)> = places.iter().map(|((host, _), sums)| ((host.clone(), String::new()), *sums)).collect();
        hosts.iter().for_each(|(host, sums)| others(&mut self.hosts, host, *sums));
        wait(&mut self.by_hour, (at - at.rem_euclid(HOUR), MOST.0), |hour| {
            hosts.iter().for_each(|(host, sums)| others(hour, host, *sums))
        });
        wait(&mut self.by_day, (at - at.rem_euclid(DAY), MOST.1), |day| {
            for (place, sums) in &places {
                // What has no path is no path's.
                if place.1.is_empty() { day.others += *sums } else { others(day, place, *sums) }
            }
        });
    }

    /// Finds out where clients are.
    fn locate(&mut self, places: Option<&Places>) {
        let unplaced = std::mem::replace(&mut self.unplaced, Ranked::new(MOST.0));
        for (client, sums) in places.into_iter().flat_map(|_| unplaced.iter()) {
            let Some(code) = places.and_then(|places| places.country(*client)) else { continue };
            let name = || places.and_then(|places| places.country_name(*client)).unwrap_or_default();
            self.countries.entry(code).or_insert_with(|| (name(), Sums::default())).1 += *sums;
        }
    }
}

fn shares(kind: i64, waiting: &Waiting) -> impl Iterator<Item = Share> {
    waiting.iter().flat_map(move |(since, ranked)| {
        let named = ranked.iter().map(move |((host, path), sums)| Share::new((kind, *since), (host, path), *sums));
        named.chain((ranked.others != Sums::default()).then(|| Share::new((kind, *since), ("", ""), ranked.others)))
    })
}

impl Throng {
    fn heard<T>(&self, of: impl FnOnce(&mut Heard) -> T) -> T {
        of(&mut self.heard.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn told<T>(&self, of: impl FnOnce(&mut Told) -> T) -> T {
        of(&mut self.told.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// What those without a name are called.
const OTHERS: &str = "(other)";

/// Midnight in UTC, before or at `at`.
fn midnight(at: i64) -> i64 {
    at - at.rem_euclid(DAY)
}

/// When the first of the last 24 hours began, with the one that it is.
fn a_day_before(at: i64) -> i64 {
    at - at.rem_euclid(HOUR) - 23 * HOUR
}

/// The busiest of the database, and the rest of what it has.
fn known(traffic: &Traffic, kind: i64, since: i64) -> Result<Ranked<Place>> {
    let (top, all) = traffic.top(kind, since, MOST_READ)?;
    let mut ranked = Ranked::new(2 * MOST.1);
    ranked.others = top.iter().fold(all, |left, (_, sums)| left.without(*sums));
    top.iter().for_each(|(place, sums)| ranked.add(place, *sums));
    Ok(ranked)
}

/// The busiest, and the others under one name.
fn listed(all: &Ranked<Place>, most: usize) -> Vec<(Place, Sums)> {
    let mut top = sorted(all.iter().map(|(place, sums)| (place.clone(), *sums)).collect(), most);
    let mut others = all.total();
    top.iter().for_each(|(_, sums)| others = others.without(*sums));
    if others.requests > 0 {
        top.push(((OTHERS.into(), OTHERS.into()), others));
    }
    top
}

fn hosts(all: Vec<(Place, Sums)>) -> Vec<(String, Sums)> {
    all.into_iter().map(|((host, _), sums)| (host, sums)).collect()
}

impl Control {
    /// A core has counted this.
    pub fn hear(&self, counts: Counts) {
        self.watch(&counts);
        self.throng.heard(|heard| heard.add(counts, now()));
    }

    /// How many days the paths and hosts are kept.
    fn traffic_days(&self) -> i64 {
        let days = self.config().log.as_ref().map_or(0, |log| log.path_stats_retention_days);
        i64::from(if days > 0 { days } else { DAYS })
    }

    /// Looks up where the clients are, and writes what has come when that is
    /// due, or at once.
    ///
    /// # Errors
    /// When the database cannot be written. What was not written waits.
    pub fn tend_throng(&self, at_once: bool) -> Result<()> {
        if self.throng.heard(|heard| !heard.unplaced.is_empty()) {
            let config = self.config();
            let places = self.geoip(config.geoip.as_ref()).and_then(|(path, _)| Places::open(&path));
            self.throng.heard(|heard| heard.locate(places.as_ref()));
        }
        self.throng.told(|told| {
            if !at_once && told.done.is_some_and(|at| at.elapsed() < WRITTEN) {
                return Ok(());
            }
            told.done = Some(Instant::now());
            let traffic = self.database().map(Traffic::new)?;
            self.write_throng(&traffic)?;
            let (at, days) = (now(), self.traffic_days());
            if told.retired.is_none_or(|at| at.elapsed() >= RETIRING) {
                traffic.retire(midnight(at) - (days - 1) * DAY)?;
                told.retired = Some(Instant::now());
            }
            told.hours = traffic.hours(midnight(at) - (days.clamp(SHOWN.0, SHOWN.1) - 1) * DAY)?;
            told.hosts = Some(known(&traffic, HOSTS, a_day_before(at))?);
            Ok(())
        })
    }

    fn write_throng(&self, traffic: &Traffic) -> Result<()> {
        let (hours, days) = self.throng.heard(|heard| (std::mem::take(&mut heard.by_hour), std::mem::take(&mut heard.by_day)));
        let mut new: Vec<_> = shares(HOSTS, &hours).chain(shares(PATHS, &days)).collect();
        if new.is_empty() {
            return Ok(());
        }
        // Two gateways that write the same rows do so in the same order.
        new.sort_by(|a, b| (a.kind, a.since, &a.host, &a.path).cmp(&(b.kind, b.since, &b.host, &b.path)));
        traffic.add(&new).inspect_err(|_| {
            self.throng.heard(|heard| {
                for (at, ranked) in hours {
                    wait(&mut heard.by_hour, (at, MOST.0), |hour| hour.append(ranked));
                }
                for (at, ranked) in days {
                    wait(&mut heard.by_day, (at, MOST.1), |day| day.append(ranked));
                }
            });
        })
    }

    /// How much came from each country since the start, by its two letters.
    pub fn countries(&self) -> Vec<(String, String, Sums)> {
        self.throng.heard(|heard| {
            let all = heard.countries.iter();
            all.map(|(code, (name, sums))| (String::from_utf8_lossy(code).into_owned(), name.clone(), *sums)).collect()
        })
    }

    /// What the traffic was about, without what is known only to the
    /// database of the days before.
    pub fn crowd(&self) -> Crowd {
        let at = now();
        self.throng.told(|told| {
            self.throng.heard(|heard| {
                let mut hours: BTreeMap<i64, Sums> = told.hours.iter().copied().collect();
                heard.by_hour.iter().for_each(|(at, ranked)| *hours.entry(*at).or_default() += ranked.total());
                let mut today = Sums::default();
                hours.range(midnight(at)..).for_each(|(_, sums)| today += *sums);
                let mut lately = told.hosts.clone().unwrap_or_else(|| Ranked::new(MOST.0));
                heard.by_hour.range(a_day_before(at)..).for_each(|(_, ranked)| lately.append(ranked.clone()));
                let clients = heard.clients.iter().map(|(client, sums)| (*client, *sums));
                let named = heard.countries.iter().map(|(code, (name, sums))| {
                    let code = String::from_utf8_lossy(code).into_owned();
                    ((code.clone(), if name.is_empty() { code } else { name.clone() }), *sums)
                });
                Crowd {
                    hosts: busiest(heard.hosts.iter().map(|((host, _), sums)| (host.clone(), *sums)), LISTED.0),
                    hosts_lately: hosts(listed(&lately, LISTED.0)),
                    clients: busiest(clients, LISTED.0),
                    countries: busiest(named, LISTED.0).into_iter().map(|((code, name), sums)| (code, name, sums)).collect(),
                    hours: hours.into_iter().collect(),
                    today,
                }
            })
        })
    }

    /// What came for each path of each host in so many days; 0 is for all
    /// that are kept.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn paths(&self, days: i32) -> Result<Vec<(Place, Sums)>> {
        let kept = self.traffic_days();
        let days = if days > 0 { i64::from(days).min(kept) } else { kept };
        let since = midnight(now()) - (days - 1) * DAY;
        self.throng.told(|_| {
            let mut all = known(&self.database().map(Traffic::new)?, PATHS, since)?;
            self.throng.heard(|heard| heard.by_day.range(since..).for_each(|(_, ranked)| all.append(ranked.clone())));
            Ok(listed(&all, LISTED.1))
        })
    }
}
