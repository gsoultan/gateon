// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Telling a Wardeon hub of findings and incidents.
//!
//! Nothing here is on the way of a request. What has to be sent waits in a
//! queue with an end, and what there is no room for is counted.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beerus::Level;
use gateon_proto::wardeon::Event;
use kinetio::time::timeout;

use super::control::Control;
use super::threats::Threat;
use crate::data::host;
use crate::data::hub::{Line, sealed};
use crate::domain::audit;
use crate::domain::hub::{self, Hub, TOGETHER, Trouble};
use crate::domain::incident::{Incident, technique};

/// How much may wait, whatever the number of events.
const MOST_BYTES: usize = 16 * 1024 * 1024;
/// How long an event waits for others to go with it.
const GATHERED: Duration = Duration::from_secs(2);
/// How long until the hub is tried again, at first and at the most.
pub(super) const PAUSE: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(30));
/// How long the gateway waits for the last ones to be sent when it ends.
const PATIENCE: Duration = Duration::from_secs(5);

/// How the sending goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HubCounts {
    /// Events that were to be sent.
    pub queued: u64,
    /// Those that the hub took.
    pub sent: u64,
    /// Those there was no room for, or that waited when sending was turned
    /// off.
    pub left_out: u64,
    /// Those that the hub did not want.
    pub refused: u64,
    /// How often they were not taken.
    pub failed: u64,
}

/// When something last went wrong, and how; and when it last went well. Both
/// in microseconds since 1970.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Course {
    /// What went wrong, for a person.
    pub trouble: Option<(&'static str, i64)>,
    /// When it went well.
    pub well_at: Option<i64>,
}

impl Course {
    /// It went wrong so; says whether it did not before.
    pub(super) fn went_wrong(&mut self, how: &'static str) -> bool {
        let (is_new, now) = (self.trouble.is_none_or(|(before, at)| before != how || self.well_at > Some(at)), audit::now());
        self.trouble = Some((how, now));
        is_new
    }
}

/// How the hub is told, for the dashboard.
#[derive(Clone, Debug, Default)]
pub struct Telling {
    /// The hub, if one is told.
    pub hub: Option<Hub>,
    /// How many events may wait.
    pub room: usize,
    /// How many do.
    pub waiting: usize,
    /// What became of all.
    pub counts: HubCounts,
    /// How it goes.
    pub course: Course,
}

/// What waits to be sent.
#[derive(Debug, Default)]
struct Waiting {
    /// Each since when.
    events: VecDeque<(Instant, Box<[u8]>)>,
    bytes: usize,
    counts: HubCounts,
    course: Course,
}

/// What a hub is to be told.
#[derive(Debug, Default)]
pub(super) struct Outbox(Mutex<Waiting>);

/// The way to the hub, which one job has.
#[derive(Debug)]
pub struct HubOutlet {
    line: Option<Line>,
    again: Option<Instant>,
    pause: Duration,
    /// How many events it takes at once.
    most: usize,
}

impl Default for HubOutlet {
    fn default() -> Self {
        Self { line: None, again: None, pause: PAUSE.0, most: TOGETHER.0 }
    }
}

impl Waiting {
    /// The oldest that go together, one behind the other, and how many they
    /// are; none while more may come to go with them.
    fn batch(&self, most: usize, is_last: bool) -> (Vec<u8>, usize) {
        let (mut body, mut count) = (Vec::new(), 0);
        for (_, event) in self.events.iter().take(most) {
            if count > 0 && body.len() + event.len() > TOGETHER.1 {
                break;
            }
            body.extend_from_slice(event);
            count += 1;
        }
        let is_full = count == most || count < self.events.len();
        let is_due = is_last || is_full || self.events.front().is_some_and(|(since, _)| since.elapsed() >= GATHERED);
        if is_due { (body, count) } else { (Vec::new(), 0) }
    }

    fn let_go(&mut self, count: usize) {
        for (_, event) in self.events.drain(..count.min(self.events.len())) {
            self.bytes = self.bytes.saturating_sub(event.len());
        }
    }
}

impl Outbox {
    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add(&self, event: Event, room: usize) {
        let event = sealed(event);
        let mut waiting = self.lock();
        if waiting.events.len() >= room || waiting.bytes + event.len() > MOST_BYTES {
            waiting.counts.left_out += 1;
            return;
        }
        waiting.counts.queued += 1;
        waiting.bytes += event.len();
        waiting.events.push_back((Instant::now(), event));
    }
}

/// How many there are, as they are counted.
fn wide(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// A finding as an event. `is_held` says whether it counts against its
/// client.
fn of_finding(of: &Threat, is_held: bool) -> Event {
    let score = if of.score == 0.0 { String::new() } else { format!("{:.2}", of.score) };
    let values = vec![
        ("event.id", of.id.clone()),
        ("rule.name", of.kind.clone()),
        ("rule.id", of.rules.clone()),
        ("event.action", of.outcome.clone()),
        ("source.ip", of.client.clone()),
        ("source.geo.country_iso_code", of.country.clone()),
        ("url.original", of.uri.clone()),
        ("http.request.method", of.method.clone()),
        ("user_agent.original", of.agent.clone()),
        ("threat.technique.id", technique(&of.kind).map_or("", |technique| technique.id).to_owned()),
        ("event.risk_score", score),
        ("gateon.category", of.category.clone()),
        ("gateon.route_id", of.route.clone()),
        ("gateon.fingerprint", of.print.clone()),
        ("gateon.held_against_source", is_held.to_string()),
        ("gateon.count", of.hits.to_string()),
    ];
    let message = if of.details.is_empty() { &of.kind } else { &of.details };
    hub::event("gateon.waf", of.at, &of.severity, message, values)
}

impl Control {
    /// How many events may wait for the hub.
    fn hub_room(&self) -> usize {
        self.env().events.hub_room.unwrap_or_else(|| match self.tier().as_str() {
            "minimal" => 512,
            "enterprise" => 16_384,
            _ => 2_048,
        })
    }

    /// The hub that is configured, if one is.
    pub(super) fn hub(&self) -> Option<Hub> {
        let config = self.config();
        // What the host is called is asked only when it is of use.
        hub::is_on(config.wardeon.as_ref()).then(|| Hub::of(config.wardeon.as_ref(), &host::name())).flatten()
    }

    fn tell_hub(&self, event: impl FnOnce() -> Event) {
        if hub::is_on(self.config().wardeon.as_ref()) {
            self.found.hubs.outbox.add(event(), self.hub_room());
        }
    }

    /// A finding was written down.
    pub(super) fn tell_hub_finding(&self, row: &Threat, is_held: bool) {
        self.tell_hub(|| of_finding(row, is_held));
    }

    /// What one client did belongs together.
    pub(super) fn tell_hub_incident(&self, incident: &Incident) {
        self.tell_hub(|| hub::of_incident(incident));
    }

    /// How the hub is told.
    pub fn hub_telling(&self) -> Telling {
        let (hub, room) = (self.hub(), self.hub_room());
        let waiting = self.found.hubs.outbox.lock();
        Telling { hub, room, waiting: waiting.events.len(), counts: waiting.counts, course: waiting.course }
    }

    /// Sends what waits for the hub, when it is time.
    pub async fn send_to_hub(&self, outlet: &mut HubOutlet) {
        self.send_events_to_hub(outlet, false).await;
    }

    async fn send_events_to_hub(&self, outlet: &mut HubOutlet, is_last: bool) {
        let Some(hub) = self.hub() else {
            *outlet = HubOutlet::default();
            let mut waiting = self.found.hubs.outbox.lock();
            let count = waiting.events.len();
            waiting.let_go(count);
            waiting.counts.left_out += wide(count);
            return;
        };
        // Another hub, or another token, is tried at once.
        if outlet.line.as_ref().is_some_and(|line| *line.hub() != hub) {
            *outlet = HubOutlet::default();
        }
        if outlet.again.is_some_and(|again| Instant::now() < again) {
            return;
        }
        outlet.again = None;
        loop {
            let (body, count) = self.found.hubs.outbox.lock().batch(outlet.most, is_last);
            if count == 0 {
                return;
            }
            let sent = async {
                let line = match outlet.line.take() {
                    Some(line) => line,
                    None => Line::to(hub.clone()).await.map_err(|_| Trouble::Away)?,
                };
                outlet.line.insert(line).send(&body).await
            };
            let sent = sent.await;
            if !self.note_sent(outlet, sent, count) {
                return;
            }
        }
    }

    /// What became of so many events; says whether the next may be sent.
    fn note_sent(&self, outlet: &mut HubOutlet, sent: Result<(), Trouble>, count: usize) -> bool {
        let mut waiting = self.found.hubs.outbox.lock();
        let Err(trouble) = sent else {
            waiting.let_go(count);
            waiting.counts.sent += wide(count);
            waiting.course.well_at = Some(audit::now());
            (outlet.pause, outlet.most) = (PAUSE.0, (outlet.most * 2).min(TOGETHER.0));
            return true;
        };
        waiting.counts.failed += 1;
        if trouble == Trouble::TooLarge && count > 1 {
            // Half of them may be little enough.
            outlet.most = count / 2;
            return true;
        }
        let why = trouble.of_sending();
        let is_new = waiting.course.went_wrong(why);
        if trouble.is_final() {
            waiting.let_go(count);
            waiting.counts.refused += wide(count);
        } else {
            outlet.again = Some(Instant::now() + outlet.pause);
            outlet.pause = (outlet.pause * 2).min(PAUSE.1);
        }
        drop(waiting);
        if is_new {
            self.log(Level::Warn, "the Wardeon hub did not take security events", &[("why", &why)]);
        }
        trouble.is_final()
    }

    /// Sends what waits for the hub before the gateway ends.
    pub fn send_last_to_hub(&self) {
        if self.found.hubs.outbox.lock().events.is_empty() {
            return;
        }
        let mut outlet = HubOutlet::default();
        let _ = kinetio::block_on(timeout(PATIENCE, self.send_events_to_hub(&mut outlet, true)));
        let left = self.found.hubs.outbox.lock().events.len();
        if left > 0 {
            self.log(Level::Warn, "not every security event was sent to the Wardeon hub", &[("left", &left)]);
        }
    }
}
