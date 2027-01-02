// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the firewalls decided, line by line in files, for whoever looks into
//! a refusal later or has a system that gathers such.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use beerus::log::Level;
use gateon_proto::v1::WafConfig;
use gateon_waf::gwaf::{Decision, TargetKind, Transaction};
use gateon_waf::leaks::is_of_leak;
use kinetio_http::json::{Number, Value, to_vec};

use super::Control;
use crate::data::ledger::Ledger;
use crate::domain::policy::Firewall;
use crate::domain::threat::Outcome;
use crate::domain::{audit, redact};

/// The name of the file of the firewall that every request passes.
const FIRST: &str = "gateon-global-waf";
/// How much is copied of what matched, and of everything else that a client
/// chose, in bytes.
const MATCHED: usize = 256;
const LONGEST: usize = 2_048;
/// How many rules are named of one request.
const RULES: usize = 64;

/// Where a firewall writes, and whether every request or only those it found
/// something in.
#[derive(Clone, Debug)]
pub struct Book {
    ledger: Arc<Ledger>,
    /// Whether requests are left out in which nothing was found.
    pub is_brief: bool,
    /// Whether its route says something else than the gateway's settings.
    pub is_own: bool,
}

/// The files that are in use.
#[derive(Debug, Default)]
pub struct Ledgers {
    /// Whether each could not be written the last time.
    open: Mutex<Vec<(Arc<Ledger>, bool)>>,
}

/// Where files of the firewalls go, and how much may wait for them.
pub struct Shelf<'a> {
    /// The files that are in use.
    pub ledgers: &'a Ledgers,
    /// Where the gateway keeps its data.
    pub data: &'a Path,
    /// Where those of routes go.
    pub within: PathBuf,
    /// How many bytes may wait to be written in each.
    pub most: usize,
}

/// A name that is good for a file, whatever the id of the route is.
fn named(route: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    let name: String = route.trim().chars().map(|c| if is_plain(c) { c } else { '_' }).collect();
    let name = name.trim_matches(['.', '_']);
    format!("{}_audit.log", if name.is_empty() { "waf" } else { name.get(..200).unwrap_or(name) })
}

impl Shelf<'_> {
    /// Where the firewall of `route` writes, whose own settings are `own`; no
    /// route is the gateway's own firewall.
    pub fn book(&self, route: &str, own: Option<&Firewall>, waf: Option<&WafConfig>) -> Book {
        let named_by_route = own.and_then(|own| own.log.as_deref()).filter(|_| !route.is_empty());
        let by_gateway = waf.map(|waf| waf.audit_log_path.trim()).filter(|path| !path.is_empty());
        let (path, is_within) = match (named_by_route, by_gateway) {
            (Some(path), _) => (self.within.join(path), true),
            // It is for an administrator to say, who may name any.
            (None, Some(path)) => (self.data.join(path), false),
            (None, None) => (self.within.join(named(if route.is_empty() { FIRST } else { route })), true),
        };
        let usual = waf.is_none_or(|waf| waf.audit_log_relevant_only || !waf.audit_log_all_requests);
        let is_brief = own.and_then(|own| own.is_log_relevant).unwrap_or(usual);
        let is_own = named_by_route.is_some() || is_brief != usual;
        Book { ledger: self.ledger(path, is_within), is_brief, is_own }
    }

    fn ledger(&self, path: PathBuf, is_within: bool) -> Arc<Ledger> {
        let mut open = self.ledgers.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((known, _)) = open.iter().find(|(known, _)| known.path == path && known.is_confined() == is_within) {
            return known.clone();
        }
        let ledger = Arc::new(Ledger::new(path, is_within.then(|| self.within.clone()), self.most));
        open.push((ledger.clone(), false));
        ledger
    }
}

impl Control {
    /// How much a log of a firewall takes at the most, and how much may wait
    /// to be written in one, in bytes.
    fn room_for_ledgers(&self) -> (u64, usize) {
        let (limit, waiting) = match self.tier().as_str() {
            "minimal" => (32, 1),
            "enterprise" => (512, 8),
            _ => (128, 4),
        };
        (self.env().waf.log.unwrap_or(limit << 20), waiting << 20)
    }

    /// Where the firewalls write.
    pub(super) fn shelf(&self) -> Shelf<'_> {
        let most = self.room_for_ledgers().1;
        Shelf { ledgers: &self.ledgers, data: &self.env().data_dir, within: self.firewall_logs(), most }
    }

    /// Writes what the firewalls decided into their files, and lets go of
    /// those that no firewall writes in any more.
    pub fn tend_ledgers(&self) {
        let (limit, _) = self.room_for_ledgers();
        let all: Vec<_> = self.ledgers.open.lock().unwrap_or_else(PoisonError::into_inner).iter().cloned().collect();
        for (ledger, has_failed) in all {
            let written = ledger.write(limit);
            let path = ledger.path.display();
            match &written {
                Ok(0) => {}
                Ok(lost) => {
                    let about: [(&str, &dyn std::fmt::Display); 2] = [("file", &path), ("left_out", lost)];
                    self.log(Level::Warn, "there was no room for every line in a log of the firewall", &about);
                }
                // It is said once until it can be written again.
                Err(e) if !has_failed => {
                    self.log(Level::Warn, "a log of the firewall cannot be written, and waits", &[("why", &e.message)]);
                }
                Err(_) => {}
            }
            let mut open = self.ledgers.open.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((_, failed)) = open.iter_mut().find(|(known, _)| Arc::ptr_eq(known, &ledger)) {
                *failed = written.is_err();
            }
            drop(open);
        }
        let mut open = self.ledgers.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.retain(|(ledger, _)| Arc::strong_count(ledger) > 1 || !ledger.is_empty());
    }
}

/// What a firewall decided about a request.
#[derive(Clone, Debug)]
pub struct Entry {
    book: Book,
    is_blocked: bool,
    has_rule: bool,
    about: Vec<(&'static str, Value)>,
    rules: Vec<u32>,
}

/// The request a line is about.
pub struct About<'a> {
    /// The route it took, if any.
    pub route: &'a str,
    /// Its method.
    pub method: &'a str,
    /// What it asked for.
    pub target: &'a str,
    /// Who sent it.
    pub client: std::net::IpAddr,
}

fn text(text: impl Into<String>) -> Value {
    Value::String(text.into())
}

fn number(number: impl Into<i64>) -> Value {
    Value::Number(Number::Int(number.into()))
}

fn clean(bytes: &[u8]) -> Value {
    let bytes = bytes.get(..bytes.len().min(LONGEST)).unwrap_or_default();
    text(redact::text(&String::from_utf8_lossy(bytes)))
}

impl Entry {
    /// What `decision` says, and what was done. `value` gives the value it was found in, as far
    /// as that is at hand. Nothing when it is not to be written.
    pub fn of(
        book: &Book,
        (decision, outcome): (&Decision, Outcome),
        seen: &Transaction,
        value: impl Fn(TargetKind, &str) -> Option<String>,
    ) -> Option<Self> {
        let mut rules = Vec::new();
        for id in seen.matches().map(|one| one.rule.derived_from.unwrap_or(one.rule.id).0) {
            if rules.len() < RULES && !rules.contains(&id) {
                rules.push(id);
            }
        }
        if book.is_brief && outcome == Outcome::Detected && !decision.is_blocked() && rules.is_empty() {
            return None;
        }
        let mut about = vec![("score", number(decision.score())), ("reason", text(decision.reason().name()))];
        match outcome {
            Outcome::Blocked => about.push(("status", number(decision.status()))),
            Outcome::Redacted => about.push(("redacted", Value::Bool(true))),
            Outcome::Detected => {}
        }
        decision.detail().into_iter().for_each(|detail| about.push(("detail", clean(detail.to_string().as_bytes()))));
        if let Some(found) = decision.finding() {
            explain(found, value, &mut about);
        }
        let has_rule = decision.finding().is_some();
        Some(Self { book: book.clone(), is_blocked: outcome == Outcome::Blocked, has_rule, about, rules })
    }

    /// What is odd about a request without any rule, and what was answered if
    /// it was refused for that.
    pub fn odd(book: &Book, status: Option<u16>, (reason, why): (&'static str, &str)) -> Self {
        let mut about = vec![("score", number(0)), ("reason", text(reason)), ("message", clean(why.as_bytes()))];
        status.into_iter().for_each(|status| about.push(("status", number(status))));
        Self { book: book.clone(), is_blocked: status.is_some(), has_rule: false, about, rules: Vec::new() }
    }

    /// Makes one of two about the same request in the same file, if `other`
    /// is that: what weighs more is kept, and the rules of both.
    pub fn join(&mut self, other: Self) -> Option<Self> {
        if !Arc::ptr_eq(&self.book.ledger, &other.book.ledger) {
            return Some(other);
        }
        let before = std::mem::take(&mut self.rules);
        let weighs = |entry: &Self| (entry.is_blocked, entry.has_rule);
        let rules = if weighs(&other) > weighs(self) {
            let rules = other.rules.clone();
            *self = other;
            [before, rules].concat()
        } else {
            [before, other.rules].concat()
        };
        self.rules.clear();
        for rule in rules {
            if self.rules.len() < RULES && !self.rules.contains(&rule) {
                self.rules.push(rule);
            }
        }
        None
    }

    /// Hands it to its file, as one line.
    pub fn write(&self, of: &About<'_>) {
        let mut all = vec![
            ("time", text(audit::written(audit::now()))),
            ("route", text(of.route)),
            ("blocked", Value::Bool(self.is_blocked)),
            ("method", clean(of.method.as_bytes())),
            ("uri", clean(of.target.as_bytes())),
            ("client_ip", text(of.client.to_string())),
        ];
        all.extend(self.about.iter().cloned());
        if !self.rules.is_empty() {
            all.push(("matched_rules", Value::Array(self.rules.iter().map(|rule| text(rule.to_string())).collect())));
        }
        self.book.ledger.add(&to_vec(&Value::Object(all.into_iter().map(|(name, value)| (name.to_owned(), value)).collect())));
    }
}

/// What was found, where, and what would silence just that.
fn explain(
    found: &gateon_waf::gwaf::Finding,
    value: impl Fn(TargetKind, &str) -> Option<String>,
    about: &mut Vec<(&'static str, Value)>,
) {
    let (rule, target, key) = (found.rule(), found.target(), String::from_utf8_lossy(found.key()));
    let id = rule.derived_from.unwrap_or(rule.id);
    about.extend([
        ("rule_id", text(id.to_string())),
        ("message", text(rule.msg.clone())),
        ("severity", text(rule.severity.name())),
        ("confidence", text(rule.confidence.name())),
        ("target", text(target.name())),
    ]);
    if !key.is_empty() {
        about.push(("key", clean(found.key())));
    }
    let reading = found.reading().to_string();
    if reading != "none" {
        about.push(("decoding", text(reading)));
    }
    let matched = found.matched();
    if !matched.is_empty() {
        let shown = String::from_utf8_lossy(matched.get(..matched.len().min(MATCHED)).unwrap_or_default());
        let holds = |text: &str| redact::text(text) != text;
        let is_secret = is_of_leak(id)
            || matches!(target, TargetKind::RequestCookies)
            || redact::is_credential(&key)
            || holds(&String::from_utf8_lossy(matched))
            || value(target, &key).is_some_and(|value| holds(&value));
        about.push(if is_secret { ("matched_bytes_withheld", Value::Bool(true)) } else { ("matched_bytes", text(shown)) });
        let (at, length) = (i64::from(found.span().off), i64::from(found.span().len));
        about.push(("matched_at", Value::Object(vec![("offset".into(), number(at)), ("length".into(), number(length))])));
    }
    if !rule.transforms.is_empty() {
        let names = rule.transforms.iter().map(|transform| text(transform.name())).collect();
        about.push(("transform_chain", Value::Array(names)));
    }
    let mut exception = vec![("rule_id".to_owned(), number(i64::from(id.0))), ("path".to_owned(), clean(found.path()))];
    exception.push(("target".to_owned(), text(target.name())));
    if !key.is_empty() {
        exception.push(("key".to_owned(), clean(found.key())));
    }
    about.push(("suggested_exception", Value::Object(exception)));
}

#[cfg(test)]
mod tests {
    use beerus::Result;

    use super::*;
    use crate::scratch;
    use crate::usecase::first_run_tests::env;

    #[test]
    fn a_file_that_cannot_be_written_is_told_once_and_one_nobody_uses_is_let_go() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let mut env = env(dir.path())?;
        env.waf.log = Some(100);
        let control = Control::open(env)?;
        let book = control.shelf().book("a/../b", None, None);
        let path = dir.path().join("audit/waf/a_.._b_audit.log");
        assert_eq!(book.ledger.path, path);
        std::fs::create_dir_all(&path)?;
        book.ledger.add(&[b'a'; 40]);
        let mut seen = control.log_begins();
        control.tend_ledgers();
        control.tend_ledgers();
        let told = control.log_since(&mut seen);
        assert_eq!(told.iter().filter(|line| line.contains("cannot be written")).count(), 1, "{told:?}");

        std::fs::remove_dir(&path)?;
        control.tend_ledgers();
        // Nothing waits, but the firewall is there still.
        book.ledger.add(&[b'b'; 40]);
        drop(book);
        control.tend_ledgers();
        // The limit is for both files together.
        assert_eq!(std::fs::read(&path)?, [&[b'b'; 40][..], b"\n"].concat());
        assert!(control.ledgers.open.lock().is_ok_and(|open| open.is_empty()));
        Ok(())
    }
}
