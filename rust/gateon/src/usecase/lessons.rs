// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway learns from the requests that it let through and the
//! backend took: what they look like, for a description of the API, and a
//! sample of them, to tune the firewall with.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use beerus::httpx::percent_decode;
use gateon_waf::gwaf::schema::infer::{Learner, Limits, to_openapi};
use kinetio_http::json::{Value, to_vec};

use super::Control;
use crate::domain::policy::Firewall;
use crate::domain::{forward, redact};

/// How many routes may be learned from at once.
pub const ROUTES: usize = 64;
/// How many parameters of a request are looked at.
const PAIRS: usize = 64;
/// How long a request of the sample is at the most, as it is written, and how
/// many parameters and headers it has.
const LONGEST: usize = 4096;
const PARTS: usize = 48;
/// What stands for a credential.
const MASK: &str = "[REDACTED]";

/// What is known of one route.
#[derive(Debug)]
pub struct Pupil(Mutex<Learner>);

impl Pupil {
    fn new() -> Self {
        Self(Mutex::new(Learner::new(Limits::default())))
    }
}

/// What a firewall has the gateway learn.
#[derive(Clone, Debug, Default)]
pub struct Lesson {
    /// What is known of its route, if that is learned.
    pupil: Option<Arc<Pupil>>,
    /// One of how many requests is kept.
    rate: Option<u32>,
}

/// All that was learned.
#[derive(Debug, Default)]
pub struct Lessons {
    routes: Mutex<BTreeMap<String, Arc<Pupil>>>,
    /// How many routes there was no room for.
    rejected: AtomicU64,
    count: AtomicU64,
    /// Those that were kept, each as a line of JSON.
    sample: Mutex<VecDeque<Box<str>>>,
}

/// What a route's requests look like so far.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    /// The route.
    pub route: String,
    /// How many requests were learned from.
    pub observed: u64,
    /// How many methods of paths the document has.
    pub operations: usize,
    /// How many requests and parameters were left out.
    pub dropped: (u64, u64),
    /// How often something has to be seen to be in it.
    pub least: u64,
    /// It as an OpenAPI document; empty when there is nothing in it.
    pub document: String,
}

/// A request that the backend took.
pub struct Taken<'a> {
    /// The route it came on.
    pub route: &'a str,
    /// Its method.
    pub method: &'a str,
    /// Its path as it was sent, and as an application reads it.
    pub path: (&'a str, &'a str),
    /// Its query as it was sent.
    pub query: &'a str,
}

fn held<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Nobody waits for something to be learned: of thousands of requests some
/// may be missed.
fn tried<T>(of: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match of.try_lock() {
        Ok(held) => Some(held),
        Err(TryLockError::Poisoned(held)) => Some(held.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

fn pairs(query: &str) -> impl Iterator<Item = (String, String)> {
    query.split('&').filter(|pair| !pair.is_empty()).filter_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        Some((percent_decode(name, true)?.to_string(), percent_decode(value, true)?.to_string()))
    })
}

impl Lesson {
    /// Whether there is nothing to learn.
    pub fn is_none(&self) -> bool {
        self.pupil.is_none() && self.rate.is_none()
    }
}

impl Lessons {
    /// What the firewall of `route` has the gateway learn. That of every
    /// request is for no route: what all of them have in common describes
    /// none.
    pub fn lesson(&self, route: &str, own: Option<&Firewall>, usual: (bool, Option<u32>)) -> Lesson {
        let is_learning = own.is_some_and(|own| own.is_learning.unwrap_or(usual.0)) && !route.is_empty();
        let rate = own.and_then(|own| own.samples).or(usual.1);
        Lesson { pupil: is_learning.then(|| self.pupil(route)).flatten(), rate }
    }

    fn pupil(&self, route: &str) -> Option<Arc<Pupil>> {
        let mut routes = held(&self.routes);
        if let Some(known) = routes.get(route) {
            return Some(known.clone());
        }
        if routes.len() >= ROUTES {
            // One that is not learned from any more makes room.
            let idle = routes.iter().find(|(_, pupil)| Arc::strong_count(pupil) == 1).map(|(route, _)| route.clone());
            let Some(idle) = idle else {
                self.rejected.fetch_add(1, Relaxed);
                return None;
            };
            routes.remove(&idle);
        }
        let pupil = Arc::new(Pupil::new());
        routes.insert(route.to_owned(), pupil.clone());
        Some(pupil)
    }

    /// Learns from a request. At most `most` are kept.
    pub fn learn<'h>(&self, lesson: &Lesson, of: &Taken<'_>, headers: impl Iterator<Item = (&'h str, &'h [u8])>, most: usize) {
        if let Some(mut learner) = lesson.pupil.as_ref().and_then(|pupil| tried(&pupil.0)) {
            let pairs: Vec<_> = pairs(of.query).take(PAIRS).collect();
            learner.observe(of.method, of.path.1, pairs.iter().map(|(name, value)| (name.as_str(), value.as_str())));
        }
        let is_due = lesson.rate.is_some_and(|rate| (self.count.fetch_add(1, Relaxed) + 1).is_multiple_of(u64::from(rate)));
        if !is_due {
            return;
        }
        let Some(line) = written(of, headers) else { return };
        if let Some(mut sample) = tried(&self.sample) {
            while sample.len() >= most.max(1) {
                sample.pop_front();
            }
            sample.push_back(line.into());
        }
    }

    /// The sample, a line for each request.
    pub fn sample(&self) -> Vec<u8> {
        held(&self.sample).iter().flat_map(|line| [line.as_bytes(), b"\n"]).flatten().copied().collect()
    }

    /// What all the routes look like, and how many there was no room for.
    pub fn drafts(&self) -> (Vec<Draft>, u64) {
        let all: Vec<_> = held(&self.routes).iter().map(|(route, pupil)| (route.clone(), pupil.clone())).collect();
        let drafts = all.into_iter().map(|(route, pupil)| {
            let (operations, stats) = {
                let learner = held(&pupil.0);
                (learner.draft(), learner.stats())
            };
            let title = format!("Draft learned from traffic on {route}");
            Draft {
                observed: stats.observed,
                operations: operations.len(),
                dropped: (stats.dropped_operations, stats.dropped_fields),
                least: Limits::default().min_samples,
                document: if operations.is_empty() { String::new() } else { to_openapi(&title, &operations) },
                route,
            }
        });
        (drafts.collect(), self.rejected.load(Relaxed))
    }

    /// Starts again with a route, if it is one.
    pub fn forget(&self, route: &str) -> bool {
        let pupil = held(&self.routes).get(route).cloned();
        pupil.as_ref().map(|pupil| *held(&pupil.0) = Learner::new(Limits::default())).is_some()
    }
}

/// A request as the tools of the engine read it. None when it would not be
/// what the client sent: one that is cut, or has a credential in its path.
///
/// Who sent it is not in it, and no credential is: a header that has one is
/// left out, and of a parameter the name stays, which an exception is for.
pub(super) fn written<'h>(of: &Taken<'_>, headers: impl Iterator<Item = (&'h str, &'h [u8])>) -> Option<String> {
    let path = of.path.0;
    if path.len() > LONGEST || of.query.len() > LONGEST || redact::text(path) != path {
        return None;
    }
    let is_secret = |name: &str, value: &str| redact::is_credential(name) || redact::text(value) != value;
    let (mut args, mut all) = (BTreeMap::new(), BTreeMap::new());
    for (name, value) in pairs(of.query) {
        let value = if is_secret(&name, &value) { MASK.to_owned() } else { value };
        args.entry(name).or_insert(Value::String(value));
    }
    for (name, value) in headers {
        let value = std::str::from_utf8(value).ok()?;
        if !name.eq_ignore_ascii_case("host") && !is_of_client(name) && !is_secret(name, value) {
            all.entry(name.to_owned()).or_insert_with(|| Value::String(value.to_owned()));
        }
    }
    if args.len() + all.len() > PARTS {
        return None;
    }
    let text = |text: &str| Value::String(text.to_owned());
    let mut entry = vec![
        ("name".to_owned(), Value::String(format!("{} {} {path}", of.route, of.method))),
        ("method".to_owned(), text(of.method)),
        ("target".to_owned(), text(path)),
    ];
    for (name, all) in [("headers", all), ("args", args)] {
        if !all.is_empty() {
            entry.push((name.to_owned(), Value::Object(all.into_iter().collect())));
        }
    }
    String::from_utf8(to_vec(&Value::Object(entry))).ok().filter(|line| line.len() <= LONGEST)
}

/// Whether a header says who the client is.
fn is_of_client(name: &str) -> bool {
    forward::is_vouched(name)
        || ["cf-connecting-ip", "cf-connecting-ipv6", "true-client-ip", "client-ip", "via"]
            .iter()
            .any(|of| forward::is_alike(of, name))
        || name.to_ascii_lowercase().ends_with("-client-ip")
}

impl Control {
    /// Learns from a request that the backend took.
    pub fn learn<'h>(&self, lesson: &Lesson, of: &Taken<'_>, headers: impl Iterator<Item = (&'h str, &'h [u8])>) {
        let usual = match self.tier().as_str() {
            "minimal" => 512,
            "enterprise" => 8192,
            _ => 2048,
        };
        self.lessons.learn(lesson, of, headers, self.env().waf.sample.1.unwrap_or(usual));
    }

    /// What was learned.
    pub fn lessons(&self) -> &Lessons {
        &self.lessons
    }
}

#[cfg(test)]
mod tests {
    use beerus::Result;
    use kinetio_http::json::from_slice;

    use super::*;
    use crate::domain::fail::invalid;

    fn taken<'a>(path: &'a str, query: &'a str) -> Taken<'a> {
        Taken { route: "r", method: "GET", path: (path, path), query }
    }

    fn firewall(is_learning: Option<bool>, samples: Option<u32>) -> Result<Firewall> {
        let fields = crate::domain::policy::tests::firewall(&[])?;
        Ok(Firewall { is_learning, samples, ..fields })
    }

    #[test]
    fn what_was_learned_is_a_document_a_firewall_takes() -> Result<()> {
        let lessons = Lessons::default();
        let lesson = lessons.lesson("r", Some(&firewall(Some(true), None)?), (false, None));
        for n in 0..40 {
            let (path, query) = (format!("/orders/{}", 1000 + n), format!("page={n}&q=red%20shoes+{n}&bad=%zz"));
            lessons.learn(&lesson, &taken(&path, &query), std::iter::empty(), 10);
        }
        let (drafts, rejected) = lessons.drafts();
        let [draft] = &drafts[..] else { return Err(invalid(format!("{drafts:?}"))) };
        assert_eq!((draft.route.as_str(), draft.observed, draft.operations, rejected), ("r", 40, 1, 0));
        assert!(draft.document.contains("/orders/{id}") && !draft.document.contains("shoes"), "{}", draft.document);
        assert!(!draft.document.contains("bad"));
        gateon_waf::api::read(&draft.document).map_err(invalid)?;
        assert!(lessons.sample().is_empty());
        assert!(lessons.forget("r") && !lessons.forget("s"));
        assert_eq!(lessons.drafts().0.first().map(|draft| (draft.observed, draft.document.as_str())), Some((0, "")));
        // Who learned before goes on.
        lessons.learn(&lesson, &taken("/a", ""), std::iter::empty(), 10);
        assert_eq!(lessons.drafts().0.first().map(|draft| draft.observed), Some(1));
        Ok(())
    }

    #[test]
    fn a_route_says_itself_and_else_the_environment_does() -> Result<()> {
        let lessons = Lessons::default();
        let none = firewall(None, None)?;
        for (route, own, usual, is_learning, rate) in [
            ("a", Some(&none), (false, None), false, None),
            ("a", Some(&none), (true, Some(9)), true, Some(9)),
            ("a", Some(&firewall(Some(false), Some(3))?), (true, Some(9)), false, Some(3)),
            // The gateway's own is in front of every API.
            ("", Some(&firewall(Some(true), Some(3))?), (true, None), false, Some(3)),
            ("", None, (true, Some(9)), false, Some(9)),
        ] {
            let lesson = lessons.lesson(route, own, usual);
            assert_eq!((lesson.pupil.is_some(), lesson.rate), (is_learning, rate), "{route:?} {own:?} {usual:?}");
        }
        Ok(())
    }

    #[test]
    fn so_many_routes_are_learned_from_and_no_more() -> Result<()> {
        let (lessons, own) = (Lessons::default(), firewall(Some(true), None)?);
        let mut all: Vec<_> = (0..ROUTES).map(|n| lessons.lesson(&n.to_string(), Some(&own), (false, None))).collect();
        assert!(lessons.lesson("more", Some(&own), (false, None)).is_none());
        assert_eq!((lessons.drafts().0.len(), lessons.drafts().1), (ROUTES, 1));
        all.pop();
        assert!(!lessons.lesson("more", Some(&own), (false, None)).is_none());
        assert_eq!(lessons.drafts().0.len(), ROUTES);
        Ok(())
    }

    #[test]
    fn one_of_so_many_is_kept_and_the_oldest_goes() -> Result<()> {
        let lessons = Lessons::default();
        let lesson = lessons.lesson("r", Some(&firewall(None, Some(3))?), (false, None));
        for n in 1..=12 {
            lessons.learn(&lesson, &taken(&format!("/{n}"), ""), std::iter::empty(), 2);
        }
        let text = String::from_utf8_lossy(&lessons.sample()).into_owned();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(
            lines,
            [r#"{"name":"r GET /9","method":"GET","target":"/9"}"#, r#"{"name":"r GET /12","method":"GET","target":"/12"}"#]
        );
        Ok(())
    }

    #[test]
    fn a_sample_has_neither_who_sent_it_nor_what_opens_something() -> Result<()> {
        let headers: [(&str, &[u8]); 10] = [
            ("Host", b"a.example"),
            ("Accept", b"*/*"),
            ("accept", b"second"),
            ("Cookie", b"theme=s3cr3t"),
            ("Authorization", b"Basic s3cr3t"),
            ("X-Forwarded-For", b"192.0.2.7"),
            ("Cf-Connecting-Ip", b"192.0.2.7"),
            ("Fastly-Client-IP", b"192.0.2.7"),
            ("Referer", b"https://a.example/?token=s3cr3t"),
            ("X-Note", b"gateon_tok_s3cr3t"),
        ];
        let of = taken("/a%20b", "q=1&q=2&api_key=s3cr3t&note=gateon_tok_s3cr3t&e=%C3%A9");
        let line = written(&of, headers.into_iter()).unwrap_or_default();
        assert!(!line.contains("s3cr3t") && !line.contains("192.0.2.7"), "{line}");
        let entry: Value = from_slice(line.as_bytes()).map_err(|e| invalid(e.to_string()))?;
        let want = br#"{"name":"r GET /a%20b","method":"GET","target":"/a%20b","headers":{"Accept":"*/*","accept":"second"},
            "args":{"api_key":"[REDACTED]","e":"\u00e9","note":"[REDACTED]","q":"1"}}"#;
        assert_eq!(entry, from_slice::<Value>(want).map_err(|e| invalid(e.to_string()))?);
        // What is cut was never sent.
        for of in [
            taken("/reset/gateon_tok_s3cr3t", ""),
            taken("/a", &format!("q={}", "a".repeat(LONGEST))),
            taken("/a", &(0..=PARTS).map(|n| format!("q{n}=1&")).collect::<String>()),
        ] {
            assert_eq!(written(&of, std::iter::empty()), None);
        }
        let long = "a".repeat(LONGEST);
        assert_eq!(written(&taken("/a", ""), [("X-Long", long.as_bytes())].into_iter()), None);
        Ok(())
    }
}
