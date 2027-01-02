// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Incidents, for the dashboard and for a collector of security events.
//!
//! Nothing here is on the way of a request: what was found is written down
//! first, and what has to be sent waits in a queue that has an end.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Level, Result};
use gateon_proto::v1::TlsClientConfig;
use kinetio::time::timeout;
use kinetio_http::Method;
use kinetio_http::tls::ClientConfig;

use super::control::Control;
use super::files::Files;
use super::threats::Threat;
use super::{VERSION, backend_tls};
use crate::config::{Collector, Env, EventEnv};
use crate::data::remote::{Ask, Asker};
use crate::data::{host, syslog::Line};
use crate::domain::audit;
use crate::domain::event::Event;
use crate::domain::incident::{Cases, Incident, Signal};
use crate::domain::network::client;
use crate::domain::syslog;

/// How many incidents the dashboard can be shown.
const LISTED: usize = 512;
/// How long until a collector is tried again, at first and at the most.
const PAUSE: (Duration, Duration) = (Duration::from_millis(500), Duration::from_secs(30));
/// How often it is tried with an event that it takes note of and refuses.
const TRIES: u32 = 5;
/// The longest answer that is read.
const ANSWER: usize = 64 * 1024;
/// How long the gateway waits for the last ones to be sent when it ends.
const PATIENCE: Duration = Duration::from_secs(5);

/// How the sending goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    /// Events that were to be sent.
    pub queued: u64,
    /// Those that were.
    pub sent: u64,
    /// Those there was no room for.
    pub left_out: u64,
    /// How often one was not taken.
    pub failed: u64,
}

/// What is on its way to a collector.
#[derive(Debug)]
struct Outbox {
    env: EventEnv,
    host: String,
    tls: ClientConfig,
    waiting: Mutex<VecDeque<Arc<str>>>,
    queued: AtomicU64,
    sent: AtomicU64,
    left_out: AtomicU64,
    failed: AtomicU64,
}

/// The incidents, and who is told of them.
#[derive(Debug, Default)]
pub(super) struct Incidents {
    cases: Mutex<Cases>,
    /// How many there were, and the newest.
    told: Mutex<(u64, VecDeque<Arc<Incident>>)>,
    outbox: Option<Outbox>,
}

/// The way to the collector, which one job has.
#[derive(Debug)]
pub struct Outlet {
    web: Option<Asker>,
    line: Option<Line>,
    again: Option<Instant>,
    pause: Duration,
    tries: u32,
}

impl Default for Outlet {
    fn default() -> Self {
        Self { web: None, line: None, again: None, pause: PAUSE.0, tries: 0 }
    }
}

/// Why an event was not taken.
enum Trouble {
    /// Nobody was there, or they have too much to do.
    Away(String),
    /// They do not want it.
    Refused(String),
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Outbox {
    fn of(env: &Env) -> Result<Option<Self>> {
        if env.events.to.is_none() {
            return Ok(None);
        }
        let tls = backend_tls::config(Some(&TlsClientConfig { enabled: true, ..<_>::default() }), &Files::of(env))?;
        let host = syslog::host(&env.traces.node.clone().unwrap_or_else(host::name));
        let (waiting, queued, sent, left_out, failed) = <_>::default();
        Ok(Some(Self { env: env.events.clone(), host, tls, waiting, queued, sent, left_out, failed }))
    }

    fn add(&self, event: &Event) {
        let line = self.env.format.write(event, (VERSION, &self.host));
        let mut waiting = lock(&self.waiting);
        if waiting.len() < self.env.room {
            waiting.push_back(line.into());
            self.queued.fetch_add(1, Relaxed);
        } else {
            self.left_out.fetch_add(1, Relaxed);
        }
    }

    fn next(&self) -> Option<Arc<str>> {
        lock(&self.waiting).front().cloned()
    }

    /// Sends one. The way there stays open for the next.
    async fn send(&self, outlet: &mut Outlet, event: &str) -> Result<(), Trouble> {
        match &self.env.to {
            None => Ok(()),
            Some(Collector::Lines(to)) => {
                let away = |e: std::io::Error| Trouble::Away(e.to_string());
                let line = match outlet.line.take() {
                    Some(line) if line.is_open().await => line,
                    _ => Line::open(to, &self.tls).await.map_err(away)?,
                };
                line.write(event.as_bytes().to_vec()).await.map_err(away)?;
                outlet.line = Some(line);
                Ok(())
            }
            Some(Collector::Web(url)) => {
                let web = match outlet.web.take() {
                    Some(web) => web,
                    None => Asker::new(ANSWER, self.env.patience).await.map_err(|e| Trouble::Away(e.message))?,
                };
                let bearer = self.env.token.as_ref().map(|token| format!("Bearer {token}"));
                let mut headers = vec![("content-type", self.env.format.media())];
                headers.extend(bearer.as_deref().map(|bearer| ("authorization", bearer)));
                let (body, patience) = (Some(event.as_bytes().to_vec()), self.env.patience);
                let answer = web.ask(&Ask { url, headers: &headers, method: Method::Post, body, most: ANSWER, patience }).await;
                let status = answer.map_err(|e| Trouble::Away(e.message))?.status;
                outlet.web = Some(web);
                let said = format!("it answered with status {status}");
                match status {
                    200..300 => Ok(()),
                    408 | 425 | 429 | 500.. if outlet.tries < TRIES => {
                        outlet.tries += 1;
                        Err(Trouble::Away(said))
                    }
                    _ => Err(Trouble::Refused(said)),
                }
            }
        }
    }

    /// Sends what waits, in order, until it is not taken. An event that the
    /// collector does not want is let go, or none after it would get there.
    async fn empty(&self, outlet: &mut Outlet) -> Result<(), String> {
        let mut refused = Ok(());
        while let Some(event) = self.next() {
            match self.send(outlet, &event).await {
                Ok(()) => drop(self.sent.fetch_add(1, Relaxed)),
                Err(Trouble::Refused(why)) => {
                    self.failed.fetch_add(1, Relaxed);
                    refused = Err(why);
                }
                Err(Trouble::Away(why)) => {
                    self.failed.fetch_add(1, Relaxed);
                    return Err(why);
                }
            }
            lock(&self.waiting).pop_front();
            (outlet.pause, outlet.tries) = (PAUSE.0, 0);
        }
        refused
    }
}

impl Incidents {
    /// Starts with what `env` asks for.
    ///
    /// # Errors
    /// When the events cannot be sent so.
    pub(super) fn of(env: &Env) -> Result<Self> {
        Ok(Self { outbox: Outbox::of(env)?, ..Self::default() })
    }

    /// An incident goes to the front of the list, once.
    fn tell(&self, incident: Incident) {
        let mut told = lock(&self.told);
        let before = told.1.len();
        told.1.retain(|one| one.id != incident.id);
        told.0 += u64::from(told.1.len() == before);
        told.1.push_front(Arc::new(incident));
        told.1.truncate(LISTED);
    }
}

/// A finding as an event.
fn event(of: &Threat) -> Event {
    let mut event = Event::of_finding(&of.kind, of.at);
    (event.severity, event.client, event.message) = (of.severity.clone(), of.client.clone(), of.details.clone());
    event.more.extend([
        ("id", of.id.clone()),
        ("category", of.category.clone()),
        ("action", of.outcome.clone()),
        ("rules", of.rules.clone()),
        ("score", format!("{:.2}", of.score)),
        ("count", of.hits.to_string()),
        ("route_id", of.route.clone()),
        ("method", of.method.clone()),
        ("request_uri", of.uri.clone()),
        ("user_agent", of.agent.clone()),
        ("country", of.country.clone()),
        ("fingerprint", of.print.clone()),
    ]);
    event
}

impl Control {
    /// How many clients are kept an eye on, and how many findings of each.
    fn eyes(&self) -> (usize, usize) {
        match self.tier().as_str() {
            "minimal" => (500, 16),
            "enterprise" => (10_000, 64),
            _ => (2_000, 32),
        }
    }

    fn proclaim(&self, incident: Result<Option<Incident>>) {
        let incident = match incident {
            Ok(Some(incident)) => incident,
            Ok(None) => return,
            Err(e) => return self.log(Level::Warn, "an incident could not be given a name", &[("err", &e)]),
        };
        let about: [(&str, &dyn std::fmt::Display); 5] = [
            ("id", &incident.id),
            ("source", &incident.who),
            ("severity", &incident.severity),
            ("requests", &incident.count),
            ("kinds", &incident.kinds.join(",")),
        ];
        self.log(Level::Warn, "what one client did belongs together", &about);
        if let Some(outbox) = &self.found.incidents.outbox {
            outbox.add(&Event::of(&incident));
        }
        self.tell_hub_incident(&incident);
        self.answer(&incident);
        self.found.incidents.tell(incident);
    }

    /// A finding was written down. `held` is what of it counts against its
    /// client.
    pub(super) fn relate(&self, row: &Threat, held: Option<Signal>) {
        if let Some(outbox) = self.found.incidents.outbox.as_ref().filter(|outbox| outbox.env.has_findings) {
            outbox.add(&event(row));
        }
        self.tell_hub_finding(row, held.is_some());
        self.alert(row, held.is_some());
        let Some(signal) = held.filter(|_| !row.who.is_empty()) else { return };
        let signal = Signal {
            id: row.id.clone(),
            client: row.client.clone(),
            print: row.print.clone(),
            country: row.country.clone(),
            at: (row.at, row.last_at),
            hits: row.hits,
            ..signal
        };
        let told = lock(&self.found.incidents.cases).add(&row.who, signal, self.eyes(), audit::now());
        self.proclaim(told);
    }

    /// A finding about `ip` is one of more requests by now.
    pub(super) fn relate_more(&self, ip: IpAddr, (id, hits, last): (&str, i64, i64)) {
        let told = lock(&self.found.incidents.cases).count(&client(ip).to_string(), (id, hits, last), audit::now());
        self.proclaim(told);
    }

    /// Forgets who has been quiet for a while.
    pub(super) fn tidy_incidents(&self) {
        lock(&self.found.incidents.cases).tidy(audit::now());
    }

    /// The newest incidents, `most` at the most; how many there were, and how
    /// many of them are kept.
    pub fn incidents(&self, most: usize) -> (Vec<Arc<Incident>>, u64, usize) {
        let told = lock(&self.found.incidents.told);
        (told.1.iter().take(most).cloned().collect(), told.0, told.1.len())
    }

    /// How the sending of events goes, when they are sent.
    pub fn sent_events(&self) -> Option<(&EventEnv, Sent)> {
        self.found.incidents.outbox.as_ref().map(|of| {
            let [queued, sent, left_out, failed] =
                [&of.queued, &of.sent, &of.left_out, &of.failed].map(|count| count.load(Relaxed));
            (&of.env, Sent { queued, sent, left_out, failed })
        })
    }

    /// Sends the events that wait to the collector.
    pub async fn send_events(&self, outlet: &mut Outlet) {
        let Some(outbox) = &self.found.incidents.outbox else { return };
        if outlet.again.is_some_and(|again| Instant::now() < again) {
            return;
        }
        outlet.again = None;
        if let Err(why) = outbox.empty(outlet).await {
            self.log(Level::Warn, "a security event was not taken", &[("to", &outbox.env.shown()), ("why", &why)]);
            outlet.again = Some(Instant::now() + outlet.pause);
            outlet.pause = (outlet.pause * 2).min(PAUSE.1);
        }
    }

    /// Sends the events that wait before the gateway ends.
    pub fn send_last_events(&self) {
        if self.found.incidents.outbox.as_ref().is_some_and(|outbox| outbox.next().is_some()) {
            let mut outlet = Outlet::default();
            let sent = kinetio::block_on(timeout(PATIENCE, self.send_events(&mut outlet)));
            if sent.is_err() || self.found.incidents.outbox.as_ref().is_some_and(|outbox| outbox.next().is_some()) {
                self.log(Level::Warn, "not every security event was sent", &[]);
            }
        }
    }
}
