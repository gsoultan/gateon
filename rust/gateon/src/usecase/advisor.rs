// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A second opinion on what the firewall let through, from a worker on
//! another host that has more time for it.
//!
//! It is asked when the request has been answered, and nothing it says
//! refuses one. It is told what was asked, without credentials, and never
//! who asked.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Code, Error, Level, Result};
use kinetio_http::Method;

use super::conduct::Fault;
use super::control::Control;
use super::lessons::{Taken, written};
use crate::data::remote::{Ask, ask};
use crate::domain::audit;
use crate::domain::settings::is_worker;
use crate::domain::threat::{Finding, Outcome, Severity, Sighting};
use crate::domain::verdict::{Verdict, printable, read};

/// How many requests are in a question.
const AT_ONCE: usize = 32;
/// How many rules are told of each.
const RULES: usize = 16;
/// The largest answer that is read.
const MOST: usize = 256 * 1024;
const PATIENCE: Duration = Duration::from_secs(10);
/// How long a worker that does not answer is left alone: at first, and at
/// the most when it goes on.
const PAUSE: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(60));
/// What an opinion counts for at the most. Nobody is refused over one.
const COUNTS: f64 = 60.0;

/// What a firewall noticed of a request that it let through.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Noticed {
    /// One of how many is asked about in which nothing was found; none of
    /// them for 0.
    pub rate: u32,
    /// The rules that found something.
    pub rules: Vec<u32>,
    /// Whether the description of the API does not have it.
    pub is_outside: bool,
}

impl Noticed {
    /// A rule found something.
    pub fn add(&mut self, rule: u32) {
        if self.rules.len() < RULES && !self.rules.contains(&rule) {
            self.rules.push(rule);
        }
    }
}

/// A request that is asked about.
#[derive(Debug)]
struct Sample {
    id: String,
    /// It as JSON, as the worker is given it.
    text: String,
    /// What stays here: whose it was.
    of: Sighting,
}

#[derive(Debug, Default)]
struct Course {
    /// Until when it is left alone, and for how long that was.
    pause: Option<(Instant, Duration)>,
    /// Why it did not answer.
    trouble: String,
    contact: i64,
    /// Whether it was said that it cannot be used.
    is_told: bool,
}

/// What is asked, and what came of it.
#[derive(Debug, Default)]
pub(super) struct Advisor {
    waiting: Mutex<VecDeque<Sample>>,
    course: Mutex<Course>,
    /// How many requests came by of which one in so many is asked about.
    passed: AtomicU64,
    offered: AtomicU64,
    dropped: AtomicU64,
    sent: AtomicU64,
    failed: AtomicU64,
    flagged: AtomicU64,
    unmatched: AtomicU64,
}

/// How it goes, for the dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Advised {
    /// Where the worker is and what its opinion does; none where there is no
    /// worker.
    pub worker: Option<(String, &'static str)>,
    /// How many can wait, and how many do.
    pub waiting: (usize, usize),
    /// How many were to be asked about, and how many there was no room for.
    pub offered: (u64, u64),
    /// How many it answered for, and how many were lost when it did not.
    pub sent: (u64, u64),
    /// In how many it found something, and how many answers were for nothing
    /// that it was asked.
    pub flagged: (u64, u64),
    /// When it answered last, in seconds since 1970, and why it does not.
    pub contact: (i64, String),
}

fn held<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A worker that may be asked.
struct Worker<'a> {
    url: &'a str,
    token: &'a str,
    is_counted: bool,
}

/// Finds for each opinion what it is about. One that is about nothing that
/// was asked, or about the same again, is only counted.
fn matched(mut asked: Vec<Sample>, all: Vec<Verdict>) -> (Vec<(Sample, Verdict)>, u64) {
    let (mut found, mut unmatched) = (Vec::new(), 0);
    for verdict in all {
        match asked.iter().position(|sample| sample.id == verdict.id) {
            Some(at) => found.push((asked.swap_remove(at), verdict)),
            None => unmatched += 1,
        }
    }
    (found, unmatched)
}

fn finding(verdict: &Verdict, rules: Vec<u32>) -> Finding {
    let why = if verdict.reason.is_empty() { String::new() } else { format!(": {}", verdict.reason) };
    Finding {
        kind: "waf_advisory".into(),
        category: "waf".into(),
        severity: match verdict.score {
            70.. => Severity::High,
            40.. => Severity::Medium,
            _ => Severity::Low,
        },
        score: f64::from(verdict.score).min(COUNTS),
        details: format!(
            "The advisory worker is {}% sure that this request, which the firewall let through, is an attack ({}){why}",
            verdict.score, verdict.label
        ),
        advice: "Read the request. If it is an attack, the rule that should have refused it is missing or switched off on this \
                 route. If it is not, the worker is wrong about your traffic, and its opinion should not count against anybody."
            .into(),
        rules,
        outcome: Outcome::Detected,
        ..Finding::default()
    }
}

impl Control {
    /// The worker, if there is one that may be asked.
    fn worker(&self) -> Option<Worker<'_>> {
        let env = &self.env().waf.advisor;
        let url = env.url.as_deref()?.trim_end_matches('/');
        let is_counted = match env.mode.as_deref().unwrap_or("record") {
            "record" => false,
            "reputation" => true,
            _ => return None,
        };
        is_worker(url).then(|| Worker { url, token: env.token.as_deref().unwrap_or_default(), is_counted })
    }

    fn room_for_samples(&self) -> usize {
        self.env().waf.advisor.most.unwrap_or_else(|| match self.tier().as_str() {
            "minimal" => 64,
            "enterprise" => 1024,
            _ => 256,
        })
    }

    /// Has the worker asked about a request that was let through, if it is
    /// one to ask about. Nobody waits for that.
    pub fn consult<'h>(
        &self,
        noticed: &Noticed,
        of: &Taken<'_>,
        headers: impl Iterator<Item = (&'h str, &'h [u8])>,
        sighting: impl FnOnce() -> Sighting,
    ) {
        let all = &self.hindsight.1;
        let is_due = || {
            let nth = all.passed.fetch_add(1, Relaxed) + 1;
            noticed.rate > 0 && nth.is_multiple_of(noticed.rate.into())
        };
        let why = match noticed {
            Noticed { is_outside: true, .. } => "outside_schema",
            Noticed { rules, .. } if !rules.is_empty() => "matched",
            _ if is_due() => "sampled",
            _ => return,
        };
        if self.worker().is_none() {
            return;
        }
        let most = self.room_for_samples();
        // A flood of such requests must not cost more than this.
        if held(&all.waiting).len() >= most {
            all.offered.fetch_add(1, Relaxed);
            all.dropped.fetch_add(1, Relaxed);
            return;
        }
        let Some(entry) = written(of, headers) else { return };
        let id = (all.offered.fetch_add(1, Relaxed) + 1).to_string();
        let rules: Vec<_> = noticed.rules.iter().map(u32::to_string).collect();
        let (rules, entry) = (rules.join(","), entry.strip_prefix('{').unwrap_or_default());
        let text = format!(r#"{{"id":"{id}","why":"{why}","rules":[{rules}],{entry}"#);
        let mut of = sighting();
        of.finding.rules.clone_from(&noticed.rules);
        held(&all.waiting).push_back(Sample { id, text, of });
    }

    /// Asks the worker about those that wait.
    pub async fn ask_worker(&self) {
        let Some(worker) = self.worker() else { return self.miss_worker() };
        loop {
            let is_left_alone = held(&self.hindsight.1.course).pause.is_some_and(|(until, _)| until > Instant::now());
            let batch: Vec<_> = {
                let mut waiting = held(&self.hindsight.1.waiting);
                let most = if is_left_alone { 0 } else { waiting.len().min(AT_ONCE) };
                waiting.drain(..most).collect()
            };
            let count = batch.len();
            if count == 0 {
                return;
            }
            match self.opinions_of(&worker, &batch).await {
                Ok(all) => self.advised(&worker, batch, all),
                Err(e) => return self.unadvised(&e.message, count as u64),
            }
            if count < AT_ONCE {
                return;
            }
        }
    }

    /// Says once that what was set cannot be used.
    fn miss_worker(&self) {
        let has_one = self.env().waf.advisor.url.is_some();
        if has_one && !std::mem::replace(&mut held(&self.hindsight.1.course).is_told, true) {
            let why = "GATEON_WAF_ADVISORY_URL has to be https://, or http:// at a loopback address, without a password or a \
                       query, and GATEON_WAF_ADVISORY_MODE record or reputation";
            self.log(Level::Error, "no advisory worker is asked about requests", &[("why", &why)]);
        }
    }

    async fn opinions_of(&self, worker: &Worker<'_>, batch: &[Sample]) -> Result<Vec<Verdict>> {
        let samples: Vec<_> = batch.iter().map(|sample| sample.text.as_str()).collect();
        let body = format!(r#"{{"samples":[{}]}}"#, samples.join(",")).into_bytes();
        let (url, bearer) = (format!("{}/v1/advise", worker.url), format!("Bearer {}", worker.token));
        let mut headers = vec![("content-type", "application/json")];
        if !worker.token.is_empty() {
            headers.push(("authorization", bearer.as_str()));
        }
        let asked = Ask { url: &url, headers: &headers, method: Method::Post, body: Some(body), most: MOST, patience: PATIENCE };
        let answer = ask(asked).await?;
        if answer.status != 200 {
            return Err(Error::new(Code::UNAVAILABLE, format!("the worker answered {}", answer.status)));
        }
        read(&answer.body)
    }

    fn advised(&self, worker: &Worker<'_>, batch: Vec<Sample>, all: Vec<Verdict>) {
        let count = batch.len() as u64;
        let (found, unmatched) = matched(batch, all);
        let of = &self.hindsight.1;
        of.sent.fetch_add(count, Relaxed);
        of.unmatched.fetch_add(unmatched, Relaxed);
        of.flagged.fetch_add(found.len() as u64, Relaxed);
        let was_away = {
            let mut course = held(&of.course);
            course.trouble.clear();
            course.contact = audit::now() / 1_000_000;
            course.pause.take().is_some()
        };
        if was_away {
            self.log(Level::Info, "the advisory worker answers again", &[]);
        }
        for (sample, verdict) in found {
            let (finding, client, route) = (finding(&verdict, sample.of.finding.rules), sample.of.client, sample.of.route);
            if let Some(ip) = client.filter(|_| worker.is_counted) {
                self.fault(ip, Fault::Advice, finding.score / 2.0);
            }
            let of = Sighting { finding: Finding::default(), route: route.clone(), ..sample.of };
            self.witness(finding, (client, &route), |finding| Sighting { finding, ..of });
        }
    }

    fn unadvised(&self, why: &str, lost: u64) {
        self.hindsight.1.failed.fetch_add(lost, Relaxed);
        let mut course = held(&self.hindsight.1.course);
        let before = course.pause.map(|(_, long)| long);
        let long = before.map_or(PAUSE.0, |before| (before * 2).min(PAUSE.1));
        course.pause = Some((Instant::now() + long, long));
        course.trouble = printable(why, 240);
        drop(course);
        if before.is_none() {
            let what = "the advisory worker did not answer; what it was asked is lost until it does";
            self.log(Level::Warn, what, &[("why", &why)]);
        }
    }

    /// How it goes.
    pub fn advice(&self) -> Advised {
        let Some(worker) = self.worker() else { return Advised::default() };
        let (of, course) = (&self.hindsight.1, held(&self.hindsight.1.course));
        let two = |a: &AtomicU64, b: &AtomicU64| (a.load(Relaxed), b.load(Relaxed));
        Advised {
            worker: Some((worker.url.to_owned(), if worker.is_counted { "reputation" } else { "record" })),
            waiting: (self.room_for_samples(), held(&of.waiting).len()),
            offered: two(&of.offered, &of.dropped),
            sent: two(&of.sent, &of.failed),
            flagged: two(&of.flagged, &of.unmatched),
            contact: (course.contact, course.trouble.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_opinion_is_about_the_request_it_names_and_only_once() {
        let sample = |id: &str| Sample {
            id: id.to_owned(),
            text: String::new(),
            of: Sighting {
                finding: Finding::default(),
                client: None,
                print: String::new(),
                route: format!("route {id}"),
                method: String::new(),
                uri: String::new(),
                agent: String::new(),
                headers: String::new(),
                reputation: 100.0,
                at: 0,
            },
        };
        let verdict =
            |id: &str| Verdict { id: id.to_owned(), label: "sqli".to_owned(), score: 80, reason: format!("about {id}") };
        let all = ["3", "1", "3", "9"].map(verdict).to_vec();
        let (found, unmatched) = matched(["1", "2", "3"].map(sample).into_iter().collect(), all);
        let told: Vec<_> = found.iter().map(|(sample, verdict)| (sample.of.route.as_str(), verdict.reason.as_str())).collect();
        assert_eq!((told, unmatched), (vec![("route 3", "about 3"), ("route 1", "about 1")], 2));
    }
}
