// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is found out about requests, kept for the dashboard.
//!
//! An attack is rarely one request. What is found again about the same client
//! within a minute is counted in the finding there is already, so that a flood
//! takes a few rows and no more, and nothing waits for the database.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Code, Error, Level, Result};
use gateon_proto::v1;

use kinetio_http::json::to_string;

use super::accounts::now;
use super::control::Control;
use super::feeds::is_believed;
use super::incidents::Incidents;
use super::reprisals::is_attack;
use crate::data::places::Places;
pub use crate::data::threats::Threat;
use crate::data::threats::{Asked, Threats, Totals};
use crate::domain::audit::{self, written};
use crate::domain::fingerprint::apart;
use crate::domain::incident::{Signal, is_held};
use crate::domain::network::client;
use crate::domain::redact;
use crate::domain::secret;
use crate::domain::source::Source;
use crate::domain::threat::{BLOCKED, Finding, Outcome, Sighting, short};

/// How often it is written how many they are by now.
const COUNTED: Duration = Duration::from_secs(10);
/// How many of the newest are kept for those who watch.
const WATCHED: usize = 256;
/// How long the numbers of all of them are good for.
const FRESH: Duration = Duration::from_secs(15);
/// How often those are let go whose time has come.
const RETIRING: Duration = Duration::from_secs(60);
/// How long they are kept, in days, when nobody says.
const DAYS: i32 = 30;
const DAY: i64 = 86_400_000_000;
/// The longest that is kept of a header's or an address's text, and of all
/// headers.
const LONGEST: (usize, usize) = (2_048, 4_096);
/// The findings one page lists when nobody says.
const PAGE: i32 = 50;
/// How many of the newest are on the first page.
const NEWEST: u32 = 10;

/// What makes two findings the same.
#[derive(Debug, PartialEq, Eq, Hash)]
struct Like {
    kind: Cow<'static, str>,
    rules: Vec<u32>,
    route: String,
    client: Option<IpAddr>,
    outcome: Outcome,
}

/// A finding that still stands for those that come.
#[derive(Debug)]
struct Open {
    id: String,
    began: Instant,
    hits: i64,
    last_at: i64,
    /// What it was, until that is made a row.
    sighting: Option<Box<Sighting>>,
    /// How many it was when that was last written, and when.
    counted: (i64, Instant),
    /// Where it is an attack: what the client looks like, and the family of
    /// attacks.
    attack: Option<(String, String)>,
}

/// A finding that is in more requests by now.
#[derive(Debug)]
struct More {
    /// Of whom it is.
    ip: IpAddr,
    id: String,
    hits: i64,
    last: i64,
    /// Where it is an attack: what the client looks like, and the family of
    /// attacks.
    attack: Option<(String, String)>,
    /// How many requests there were since it was last told.
    new: i64,
}

/// What is to be written.
#[derive(Debug, Default)]
struct Unwritten {
    rows: Vec<Threat>,
    /// By id, how many there are by now and when the last was.
    more: HashMap<String, (i64, i64)>,
    retired: Option<Instant>,
}

/// What was found lately.
#[derive(Debug, Default)]
pub(super) struct Found {
    open: Mutex<HashMap<Like, Open>>,
    unwritten: Mutex<Unwritten>,
    /// The newest with their number, which counts up from 1.
    watched: Mutex<(u64, VecDeque<Arc<Threat>>)>,
    totals: Mutex<Option<(Instant, Arc<Numbers>)>>,
    /// How many there was no room for.
    lost: AtomicU64,
    /// What of it belongs together.
    pub(super) incidents: Incidents,
    /// Who is told at once.
    pub(super) alerts: super::alerts::Alerts,
    /// What a Wardeon hub is told of it, and what that had blocked.
    pub(super) hubs: super::hub_blocks::Hubs,
    /// The files that nobody should change.
    pub(super) files: super::watched::Watched,
    /// What is unusual in all of it.
    pub(super) unusual: super::unusual::Unusual,
    /// Who signed in, and from where.
    pub(super) travels: super::travels::Travels,
    /// Who is turned away for it.
    pub(super) reprisals: super::reprisals::Reprisals,
}

/// The numbers of all findings, and the newest of them.
#[derive(Debug, Default)]
pub struct Numbers {
    /// The numbers.
    pub totals: Totals,
    /// Whose networks the clients in them are in, in the same order.
    pub owners: Vec<String>,
    /// The newest.
    pub newest: Vec<Threat>,
}

/// How much room there is for findings.
#[derive(Debug)]
struct Room {
    /// How many of single clients are open at the most, and how many with
    /// those of many.
    open: (usize, usize),
    /// How long one stands for all that are like it.
    folds: Duration,
    /// How many are kept in the database.
    kept: u32,
}

impl Found {
    fn lose(&self) {
        self.lost.fetch_add(1, Relaxed);
    }

    /// Counts a finding with those that are like it. What it is is asked only
    /// of the first.
    fn add(&self, mut like: Like, most: (usize, usize), sighting: impl FnOnce() -> Sighting) {
        let at = audit::now();
        let count = |open: &mut HashMap<Like, Open>, like: &Like| {
            open.get_mut(like).map(|known| (known.hits, known.last_at) = (known.hits + 1, at)).is_some()
        };
        let open = || self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if count(&mut open(), &like) {
            return;
        }
        let mut sighting = sighting();
        let Ok(id) = secret::identifier() else { return self.lose() };
        let mut open = open();
        if open.len() >= most.0 {
            // There are too many who do it to tell them all apart.
            (like.client, like.rules) = (None, Vec::new());
            sighting.finding.place = None;
            sighting.client = None;
            sighting.finding.details.insert_str(0, "From many addresses, of which the first: ");
            if !open.contains_key(&like) && open.len() >= most.1 {
                return self.lose();
            }
        }
        if count(&mut open, &like) {
            return;
        }
        let now = Instant::now();
        let attack = is_attack(&sighting.finding).then(|| (sighting.print.clone(), sighting.finding.category.to_string()));
        let (sighting, counted) = (Some(Box::new(sighting)), (1, now));
        open.insert(like, Open { id, began: now, hits: 1, last_at: at, sighting, counted, attack });
    }

    /// The findings that are no rows yet; what has to be written of the
    /// others is put with what is unwritten.
    ///
    /// After them come those that are more by now, where they are held against
    /// somebody.
    fn gather(&self, unwritten: &mut Unwritten, folds: Duration) -> (Vec<(String, i64, Sighting)>, Vec<More>) {
        let (mut new, mut again) = (Vec::new(), Vec::new());
        self.open.lock().unwrap_or_else(PoisonError::into_inner).retain(|like, open| {
            let is_over = open.began.elapsed() >= folds;
            if let Some(sighting) = open.sighting.take() {
                open.counted = (open.hits, Instant::now());
                new.push((open.id.clone(), open.hits, *sighting));
            } else if open.hits > open.counted.0 && (is_over || open.counted.1.elapsed() >= COUNTED) {
                let new = open.hits - open.counted.0;
                open.counted = (open.hits, Instant::now());
                unwritten.more.insert(open.id.clone(), (open.hits, open.last_at));
                if let Some(ip) = like.client.filter(|_| is_held(&like.kind, like.outcome)) {
                    let (id, attack) = (open.id.clone(), open.attack.clone());
                    again.push(More { ip, id, hits: open.hits, last: open.last_at, attack, new });
                }
            }
            !is_over
        });
        (new, again)
    }

    fn show(&self, row: &Threat) {
        let mut watched = self.watched.lock().unwrap_or_else(PoisonError::into_inner);
        watched.0 += 1;
        watched.1.push_back(Arc::new(row.clone()));
        if watched.1.len() > WATCHED {
            watched.1.pop_front();
        }
    }
}

/// A finding as it is kept: no credential is in it, nor anything too long.
fn row((id, hits, of): (String, i64, Sighting), places: Option<&Places>) -> Threat {
    let Sighting { finding, print, .. } = of;
    let place = of.client.and_then(|ip| places?.of(ip)).unwrap_or_default();
    let of_build = || Source::parse(&format!("{print}|{}", of.client?)).map(|build| build.key());
    let hidden = |text: &str, most| short(&redact::text(&short(text, most)), most);
    let rules: Vec<_> = finding.rules.iter().map(u32::to_string).collect();
    Threat {
        id,
        hits,
        at: of.at,
        last_at: of.at,
        build: if print.is_empty() { String::new() } else { of_build().unwrap_or_default() },
        kind: short(&finding.kind, 64),
        category: short(&finding.category, 64),
        severity: finding.severity.name().into(),
        score: finding.score,
        details: hidden(&finding.details, LONGEST.0),
        advice: finding.advice.into_owned(),
        rules: format!("[{}]", rules.join(",")),
        place: finding.place.as_ref().map(to_string).unwrap_or_default(),
        outcome: finding.outcome.name().into(),
        client: of.client.map(|ip| ip.to_string()).unwrap_or_default(),
        who: of.client.map(|ip| client(ip).to_string()).unwrap_or_default(),
        print,
        route: of.route,
        method: short(&of.method, 32),
        uri: hidden(&of.uri, LONGEST.0),
        agent: hidden(&of.agent, LONGEST.0),
        headers: hidden(&of.headers, LONGEST.1),
        reputation: of.reputation,
        country: place.country,
        latitude: place.latitude,
        longitude: place.longitude,
    }
}

impl Threat {
    /// Whether it was refused.
    pub fn is_blocked(&self) -> bool {
        self.outcome == BLOCKED
    }

    /// As the API tells it. `is_out` is whether the client is turned away.
    pub fn told(&self, is_out: bool) -> v1::Anomaly {
        let of = self.clone();
        v1::Anomaly {
            mitigated: is_out || self.is_blocked(),
            timestamp: written(of.at),
            occurrences: i32::try_from(of.hits).unwrap_or(i32::MAX),
            id: of.id,
            r#type: of.kind,
            severity: of.severity,
            description: of.details,
            source: of.client,
            recommendation: of.advice,
            latitude: of.latitude,
            longitude: of.longitude,
            country_code: of.country,
            score: of.score,
            ja4: apart(&of.print).0.to_owned(),
            ja4h: apart(&of.print).1.to_owned(),
            ja4plus: of.print,
            route_id: of.route,
            request_uri: of.uri,
            category: of.category,
            action_taken: of.outcome,
            request_headers: of.headers,
            user_agent: of.agent,
            http_method: of.method,
            triggered_rules: of.rules,
            reputation: of.reputation,
            ..v1::Anomaly::default()
        }
    }
}

impl Control {
    /// The tier's room, and what the environment says instead.
    fn room(&self) -> Room {
        let (open, folds, kept) = match self.tier().as_str() {
            "minimal" => (1_024, 300, 20_000),
            "enterprise" => (8_192, 60, 500_000),
            _ => (4_096, 60, 100_000),
        };
        let open = self.env.threats.open.unwrap_or(open);
        let folds = self.env.threats.folds.unwrap_or(Duration::from_secs(folds));
        Room { open: (open, open + open.div_ceil(8)), folds, kept }
    }

    fn threats(&self) -> Result<Threats> {
        self.database().map(Threats::new)
    }

    /// Something was found about a request. `sighting` says in which, and is
    /// asked when it is the first of its kind in a while.
    pub fn witness(&self, finding: Finding, who: (Option<IpAddr>, &str), sighting: impl FnOnce(Finding) -> Sighting) {
        self.marks.add(&finding, who.1);
        if self.is_new() {
            return;
        }
        self.wonder(&finding, who.0);
        let like = Like {
            kind: finding.kind.clone(),
            rules: finding.rules.clone(),
            route: who.1.to_owned(),
            client: who.0,
            outcome: finding.outcome,
        };
        self.found.add(like, self.room().open, || sighting(finding));
    }

    /// Makes rows of what was found, and sees what belongs together.
    fn take_in(&self, unwritten: &mut Unwritten, most: usize) {
        let (new, again) = self.found.gather(unwritten, self.room().folds);
        if !new.is_empty() {
            let config = self.config();
            let places = self.geoip(config.geoip.as_ref()).and_then(|(path, _)| Places::open(&path));
            for one in new {
                let found = &one.2.finding;
                let held = (!found.is_of_backend && is_held(&found.kind, found.outcome)).then(|| Signal::of(found));
                let is_attack = held.is_some() && is_attack(found);
                let row = row(one, places.as_ref());
                self.found.show(&row);
                self.relate(&row, held);
                if let Some(ip) = row.client.parse().ok().filter(|_| is_attack) {
                    self.attacked(ip, &row.print, &row.category, (row.hits, row.at));
                }
                if unwritten.rows.len() < most { unwritten.rows.push(row) } else { self.found.lose() }
            }
        }
        for More { ip, id, hits, last, attack, new } in again {
            self.relate_more(ip, (&id, hits, last));
            if let Some((print, category)) = attack {
                self.attacked(ip, &print, &category, (new, last));
            }
        }
        self.turn_away_attackers();
        self.tidy_incidents();
    }

    /// Writes down what was found, and lets go of what was kept long enough.
    /// What cannot be written waits, as long as there is room.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn tend_threats(&self) -> Result<()> {
        let Room { open: (_, most), kept, .. } = self.room();
        let mut unwritten = self.found.unwritten.lock().unwrap_or_else(PoisonError::into_inner);
        self.take_in(&mut unwritten, most);
        if unwritten.more.len() > most {
            unwritten.more.clear();
        }
        let lost = self.found.lost.swap(0, Relaxed);
        if lost > 0 {
            self.log(Level::Warn, "there was no room to keep everything that was found", &[("left_out", &lost)]);
        }
        let is_due = unwritten.retired.is_none_or(|at| at.elapsed() >= RETIRING);
        if unwritten.rows.is_empty() && unwritten.more.is_empty() && !is_due {
            return Ok(());
        }
        let threats = self.threats()?;
        let more: Vec<_> = unwritten.more.iter().map(|(id, (hits, last))| (id.clone(), *hits, *last)).collect();
        threats.add(&mut unwritten.rows, &more)?;
        unwritten.rows.clear();
        unwritten.more.clear();
        if is_due {
            unwritten.retired = Some(Instant::now());
            let days = self.config().log.as_ref().map_or(0, |log| log.security_threat_retention_days);
            let days = if days > 0 { days } else { DAYS };
            self.retire_threats(&threats, audit::now() - i64::from(days) * DAY, kept)?;
        }
        Ok(())
    }

    /// Whether the client of a finding is turned away by now.
    fn is_out(&self, of: &Threat) -> bool {
        let print = || (!of.print.is_empty()).then(|| of.print.clone());
        of.client.parse().is_ok_and(|ip| {
            self.is_barred(ip, print) || self.is_banned(ip) || (is_believed(&self.config()) && self.is_listed(ip))
        })
    }

    /// The findings that are asked for.
    pub(super) fn found(&self, asked: &v1::ListSecurityThreatsRequest) -> Result<v1::ListSecurityThreatsResponse> {
        let size = if asked.limit > 0 { asked.limit } else { PAGE };
        let (threats, total) = self.threats()?.page(&Asked {
            search: short(&asked.search, 256),
            category: short(&asked.category, 64),
            is_open: asked.status == "detected",
            now: now(),
            skip: u32::try_from(asked.offset).unwrap_or(0),
            size: u32::try_from(size).unwrap_or(0),
        })?;
        Ok(v1::ListSecurityThreatsResponse {
            threats: threats.iter().map(|one| one.told(self.is_out(one))).collect(),
            total_count: i32::try_from(total).unwrap_or(i32::MAX),
        })
    }

    /// A finding as it is kept.
    pub(super) fn kept_finding(&self, id: &str) -> Result<Option<Threat>> {
        self.threats()?.one(id)
    }

    /// A finding in full.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`], or when the database cannot be read.
    pub fn finding(&self, id: &str) -> Result<v1::Anomaly> {
        let found = self.threats()?.one(id)?;
        let found = found.ok_or_else(|| Error::new(Code::NOT_FOUND, format!("there is no record of a finding {id:?}")))?;
        Ok(found.told(self.is_out(&found)))
    }

    /// What was found after number `seen`, and the number of the last. Who
    /// falls behind by more than are kept misses some.
    pub fn found_since(&self, seen: u64) -> (Vec<Arc<Threat>>, u64) {
        let watched = self.found.watched.lock().unwrap_or_else(PoisonError::into_inner);
        let new = usize::try_from(watched.0.saturating_sub(seen)).unwrap_or(usize::MAX).min(watched.1.len());
        (watched.1.iter().skip(watched.1.len() - new).cloned().collect(), watched.0)
    }

    /// The number of the newest finding.
    pub fn latest_found(&self) -> u64 {
        self.found.watched.lock().unwrap_or_else(PoisonError::into_inner).0
    }

    /// The numbers of the findings, not older than a few seconds. While the
    /// database cannot be read they are those of before.
    pub fn threat_numbers(&self) -> Arc<Numbers> {
        let mut known = self.found.totals.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, numbers)) = known.as_ref().filter(|(at, _)| at.elapsed() < FRESH) {
            return numbers.clone();
        }
        let read = || {
            let threats = self.threats()?;
            let newest = threats.page(&Asked { size: NEWEST, ..Asked::default() })?.0;
            let totals = threats.totals(audit::now() - DAY)?;
            let owners = self.owners(totals.clients.iter().map(|(client, _)| client.as_str()));
            Ok::<_, Error>(Numbers { totals, owners, newest })
        };
        let numbers = match read() {
            Ok(numbers) => Arc::new(numbers),
            Err(_) => known.as_ref().map(|(_, before)| before.clone()).unwrap_or_default(),
        };
        *known = Some((Instant::now(), numbers.clone()));
        numbers
    }
}

#[cfg(test)]
impl Control {
    /// Has the numbers read again.
    pub(super) fn forget_numbers(&self) {
        *self.found.totals.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Has what is found again told at the next turn.
    pub(super) fn age_findings(&self) {
        for open in self.found.open.lock().unwrap_or_else(PoisonError::into_inner).values_mut() {
            open.counted.1 = open.counted.1.checked_sub(COUNTED).unwrap_or(open.counted.1);
        }
    }
}
