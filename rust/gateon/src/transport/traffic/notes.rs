// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is to be known of a request once it is over: for the log, and for
//! the dashboard.

use std::borrow::Cow;
use std::net::IpAddr;

use beerus::Level;
use kinetio_http::Request;

use super::{Traffic, draft};
use crate::domain::audit;
use crate::domain::fingerprint::ja4h;
use crate::domain::threat::{Finding, Outcome, Severity, Sighting};
use crate::usecase::{About, Noted};

/// The most that is copied of the headers, in bytes.
const HEADERS: usize = 4 * 1024;

/// What was found while a request was on its way.
#[derive(Debug, Default)]
pub struct Notes {
    told: Vec<(&'static str, String)>,
    found: Vec<Finding>,
    noted: Vec<Noted>,
}

impl Notes {
    /// What the operator has to know, and why.
    pub fn push(&mut self, (what, why): (&'static str, String)) {
        self.told.push((what, why));
    }

    /// What is to be on the dashboard. One request is no two findings of a
    /// kind, whoever looks at it how often.
    pub fn find(&mut self, finding: Finding) {
        let Some(known) = self.found.iter_mut().find(|known| known.kind == finding.kind) else {
            return self.found.push(finding);
        };
        if finding.severity > known.severity {
            (known.severity, known.score) = (finding.severity, finding.score);
        }
        for rule in finding.rules {
            if !known.rules.contains(&rule) {
                known.rules.push(rule);
            }
        }
    }

    /// What a file of a firewall is to have of it. One request is one line in
    /// a file.
    pub fn note(&mut self, entry: Option<Noted>) {
        let mut left = entry;
        for known in &mut self.noted {
            left = left.and_then(|entry| known.join(entry));
        }
        self.noted.extend(left);
    }

    /// All that is in `other` too.
    pub fn append(&mut self, other: Self) {
        self.told.extend(other.told);
        other.found.into_iter().for_each(|finding| self.find(finding));
        other.noted.into_iter().for_each(|entry| self.note(Some(entry)));
    }

    /// Writes all of it down: about a request of `client` for this route.
    pub(super) fn write(&self, traffic: &Traffic, req: &Request<'_>, is_tls: bool, (client, route): (IpAddr, &str)) {
        for (what, why) in &self.told {
            traffic.control.log_of_request(Level::Warn, what, &[("path", &req.path()), ("why", why)]);
        }
        let about = About { route, method: req.method().as_str(), target: req.target(), client };
        self.noted.iter().for_each(|entry| entry.write(&about));
        for finding in &self.found {
            traffic.witness(finding.clone(), req, is_tls, (client, route));
        }
    }
}

/// Something that was refused.
pub fn refused(kind: &'static str, category: &'static str, severity: Severity, details: impl Into<String>) -> Finding {
    Finding {
        kind: kind.into(),
        category: category.into(),
        severity,
        score: points(severity),
        details: details.into(),
        outcome: Outcome::Blocked,
        ..Finding::default()
    }
}

/// How much something that is so bad counts for, out of 100.
pub const fn points(severity: Severity) -> f64 {
    match severity {
        Severity::Low => 10.0,
        Severity::Medium => 40.0,
        Severity::High => 70.0,
        Severity::Critical => 100.0,
    }
}

fn headers(req: &Request<'_>) -> String {
    let mut all = String::new();
    for header in req.headers().iter().take_while(|header| header.name.len() < HEADERS) {
        let value = header.value.get(..header.value.len().min(HEADERS)).unwrap_or_default();
        all.extend([header.name, ": ", &String::from_utf8_lossy(value), "\n"]);
        if all.len() >= HEADERS {
            break;
        }
    }
    all
}

impl Traffic {
    /// Keeps a finding for the dashboard.
    pub(super) fn witness(&self, finding: Finding, req: &Request<'_>, is_tls: bool, (ip, route): (IpAddr, &str)) {
        let client = (!finding.is_of_backend).then_some(ip);
        self.control.witness(finding, (client, route), |mut finding| {
            let shown = draft::shown(req, is_tls).filter(|_| client.is_some()).map(|shown| ja4h(&shown));
            if client.is_none() {
                finding.details.push_str(&format!(" It was in the answer to {ip}."));
            }
            let agent = super::first(req, "user-agent").unwrap_or_default();
            Sighting {
                finding,
                client,
                print: shown.map(|print| String::from_utf8_lossy(&print).into_owned()).unwrap_or_default(),
                route: route.to_owned(),
                method: req.method().as_str().to_owned(),
                uri: req.target().to_owned(),
                agent: agent.to_owned(),
                headers: headers(req),
                reputation: 100.0 - self.control.threat(ip),
                at: audit::now(),
            }
        });
    }
}

/// A name that a module of the operator gave, which may be any.
pub fn named(name: &str, otherwise: &'static str) -> Cow<'static, str> {
    if name.trim().is_empty() { otherwise.into() } else { name.to_owned().into() }
}
