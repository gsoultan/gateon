// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Telling people at once: of attacks that their playbooks are for, and of
//! whatever means that the gateway may be in somebody else's hands.
//!
//! An attacker decides how many attacks there are. What waits has an end, and
//! what is about the gateway itself waits apart, where no flood can push it
//! out.

use std::collections::VecDeque;
use std::net::{IpAddr, ToSocketAddrs};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use beerus::{Code, Error, Level, Result};
use gateon_proto::v1::{AlertPlaybook, AlertingConfig, GlobalConfig};
use kinetio::JoinSet;
use kinetio::time::timeout;
use kinetio_http::Method;

use super::conduct::Fault;
use super::control::Control;
use super::threats::Threat;
use super::trail::Note;
use crate::data::remote::{Ask, Asker};
use crate::domain::alert::{self, Act, Alert, Letter, is_for, letter};
use crate::domain::audit;
use crate::domain::fingerprint::apart;
use crate::domain::secret;
use crate::domain::target::{is_metadata, split};

/// How many wait of each of the two.
const ROOM: usize = 256;
/// How many are on their way at once.
const AT_ONCE: usize = 32;
/// How long one may take.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long the gateway waits for the last ones when it ends.
const LAST: Duration = Duration::from_secs(5);
/// The longest answer that is read.
const ANSWER: usize = 64 * 1024;
const ADVICE: &str = "If nobody on your team did this, treat the gateway as taken over: see doc/incident-compromise.md.";

/// What waits to be sent.
#[derive(Debug, Default)]
pub(super) struct Alerts {
    /// Of the gateway itself.
    own: Mutex<VecDeque<Letter>>,
    /// Of attacks.
    attacks: Mutex<VecDeque<Letter>>,
    left_out: AtomicU64,
}

fn lock(of: &Mutex<VecDeque<Letter>>) -> MutexGuard<'_, VecDeque<Letter>> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Alerts {
    fn add(&self, to: &Mutex<VecDeque<Letter>>, letter: Letter) {
        let mut waiting = lock(to);
        if waiting.len() < ROOM {
            waiting.push_back(letter);
        } else {
            self.left_out.fetch_add(1, Relaxed);
        }
    }

    pub(super) fn next(&self) -> Option<Letter> {
        let own = lock(&self.own).pop_front();
        own.or_else(|| lock(&self.attacks).pop_front())
    }

    pub(super) fn is_empty(&self) -> bool {
        lock(&self.own).is_empty() && lock(&self.attacks).is_empty()
    }

    /// How many wait of each.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> (usize, usize) {
        (lock(&self.own).len(), lock(&self.attacks).len())
    }

    #[cfg(test)]
    pub(super) fn put(&self, letter: Letter) {
        self.add(&self.attacks, letter);
    }
}

/// What is on its way, which one job has.
#[derive(Debug, Default)]
pub struct Post {
    web: Option<Rc<Asker>>,
    sending: JoinSet<Result<(), (String, String)>>,
}

/// Where alerts go, if they are on.
fn on(config: &GlobalConfig) -> Option<&AlertingConfig> {
    config.alerting.as_ref().filter(|alerting| alerting.enabled)
}

impl From<&Threat> for Alert {
    fn from(of: &Threat) -> Self {
        let (ja4, ja4h) = apart(&of.print);
        let (ja4, ja4h, is_blocked) = (ja4.to_owned(), ja4h.to_owned(), of.is_blocked());
        let of = of.clone();
        Self {
            id: of.id,
            kind: of.kind,
            source: of.client,
            fingerprint: of.print,
            ja4,
            ja4h,
            score: of.score,
            details: of.details,
            timestamp: audit::written(of.at),
            country: of.country,
            route: of.route,
            uri: of.uri,
            method: of.method,
            headers: of.headers,
            agent: of.agent,
            category: of.category,
            severity: of.severity,
            outcome: of.outcome,
            mitigated: is_blocked,
            recommendation: of.advice,
            rules: of.rules,
            reputation: of.reputation,
        }
    }
}

/// Refuses an address that leads to what only this machine may ask. Its name
/// was judged when it was saved, and may lead elsewhere now.
///
/// # Errors
/// When it does.
pub(super) async fn is_elsewhere(url: &str, may_be_link_local: bool) -> Result<()> {
    let host = url.split_once("://").and_then(|(_, rest)| split(rest.split(['/', '?', '#']).next()?));
    let host = host.map(|(host, _)| host.to_owned()).unwrap_or_default();
    let all = kinetio::spawn_blocking(move || (host.as_str(), 0).to_socket_addrs().map(Iterator::collect::<Vec<_>>)).await;
    if all.is_ok_and(|all| all.iter().any(|at| is_metadata(at.ip(), may_be_link_local))) {
        return Err(Error::new(Code::FORBIDDEN, "it leads to the metadata service of this machine's cloud"));
    }
    Ok(())
}

/// Sends one. Nothing that is said of it has the address in it, which is a
/// secret.
async fn send(web: &Asker, letter: &Letter, may_be_link_local: bool) -> Result<()> {
    is_elsewhere(&letter.url, may_be_link_local).await?;
    let headers = [("content-type", "application/json")];
    let (body, url) = (Some(letter.body.clone()), letter.url.as_str());
    let ask = Ask { url, headers: &headers, method: Method::Post, body, most: ANSWER, patience: PATIENCE };
    match web.ask(&ask).await?.status {
        200..300 => Ok(()),
        status => Err(Error::new(Code::UNAVAILABLE, format!("it answered with status {status}"))),
    }
}

impl Control {
    /// Something was found: who wants to hear of it does, and what they want
    /// done is. `is_held` is whether it counts against its client, which
    /// alone lets anybody be turned away.
    pub(super) fn alert(&self, row: &Threat, is_held: bool) {
        let config = self.config();
        let Some(alerting) = on(&config).filter(|alerting| !alerting.playbooks.is_empty()) else { return };
        let alert = Alert::from(row);
        for playbook in alerting.playbooks.iter().filter(|playbook| is_for(playbook, &alert)) {
            let wanted = alerting.dispatchers.iter().filter(|to| playbook.dispatcher_ids.contains(&to.id));
            for letter in wanted.filter_map(|to| letter(to, &alert)) {
                self.found.alerts.add(&self.found.alerts.attacks, letter);
            }
            if let Some(ip) = alert.source.parse().ok().filter(|_| is_held) {
                self.act(playbook, ip, &config);
            }
        }
    }

    fn act(&self, playbook: &AlertPlaybook, ip: IpAddr, config: &GlobalConfig) {
        match Act::named(&playbook.action) {
            Some(Act::Block) => self.turn_away_for(ip, &format!("the playbook {:?} says so", playbook.name)),
            Some(Act::Challenge) if self.why_never_blocked(ip).is_none() => {
                let asked = config.security_advanced.as_ref().and_then(|all| all.pow.as_ref()).filter(|pow| pow.enabled);
                let Some(pow) = asked else { return };
                let least = if pow.score_threshold > 0.0 { pow.score_threshold } else { 20.0 };
                // A little more than it takes, or time alone would be enough.
                self.burden(ip, Fault::Incident, (least + 1.0 - self.threat(ip)).max(0.0));
            }
            _ => {}
        }
    }

    /// Somebody did something with the gateway. All who can be told are told
    /// of what weighs, as `config` names them: a playbook that nobody wrote
    /// must not be why nobody knows.
    pub(super) fn alarm(&self, config: &GlobalConfig, note: &Note) {
        let Some(alerting) = on(config) else { return };
        let Some(severity) = alert::weight(note.action, note.resource, &note.details) else { return };
        let alert = Alert {
            id: secret::identifier().unwrap_or_default(),
            kind: format!("admin_{}_{}", note.action, note.resource),
            category: "admin".into(),
            severity: severity.name().into(),
            source: note.ip.to_string(),
            details: format!("{}: {}", note.who, note.details),
            timestamp: audit::written(audit::now()),
            recommendation: ADVICE.into(),
            ..Alert::default()
        };
        for letter in alerting.dispatchers.iter().filter_map(|to| letter(to, &alert)) {
            self.found.alerts.add(&self.found.alerts.own, letter);
        }
    }

    /// Takes note of one that was sent; of none when there is none.
    async fn sent(&self, post: &mut Post) -> bool {
        let Some(sent) = post.sending.join_next().await else { return false };
        if let Ok(Err((to, why))) = sent {
            self.log(Level::Error, "an alert was not taken", &[("to", &to), ("err", &why)]);
        }
        true
    }

    /// Sends what waits. Who does not answer keeps nobody else waiting.
    pub async fn send_alerts(&self, post: &mut Post) {
        let left_out = self.found.alerts.left_out.swap(0, Relaxed);
        if left_out > 0 {
            self.log(Level::Warn, "there was no room for every alert", &[("left_out", &left_out)]);
        }
        while timeout(Duration::ZERO, self.sent(post)).await.is_ok_and(|is_any| is_any) {}
        while post.sending.len() < AT_ONCE {
            let Some(letter) = self.found.alerts.next() else { return };
            let web = match &post.web {
                Some(web) => web.clone(),
                None => match Asker::new(ANSWER, PATIENCE).await {
                    Ok(web) => post.web.insert(Rc::new(web)).clone(),
                    Err(e) => return self.log(Level::Error, "no alert can be sent", &[("err", &e)]),
                },
            };
            let may_be_link_local = self.env.link_local_targets;
            post.sending.spawn(async move { send(&web, &letter, may_be_link_local).await.map_err(|e| (letter.to, e.message)) });
        }
    }

    /// Sends what waits before the gateway ends.
    pub fn send_last_alerts(&self) {
        if self.found.alerts.is_empty() {
            return;
        }
        let all = async {
            let mut post = Post::default();
            while !self.found.alerts.is_empty() {
                self.send_alerts(&mut post).await;
                while self.sent(&mut post).await {}
            }
        };
        if kinetio::block_on(timeout(LAST, all)).is_err() {
            self.log(Level::Warn, "not every alert was sent", &[]);
        }
    }
}
