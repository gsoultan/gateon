// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Findings about one client that belong together.
//!
//! One refused request may be a mistake. Several within minutes, of which at
//! least one was no mere limit, are somebody at work.

use std::collections::{HashMap, VecDeque};

use beerus::Result;
use kinetio_http::json::ToJson;

use super::audit::written;
use super::secret;
use super::threat::{Finding, Outcome, Severity};

const SECOND: i64 = 1_000_000;
/// How long a finding counts.
const WINDOW: i64 = 5 * 60 * SECOND;
/// How many requests it takes.
const LEAST: i64 = 3;
/// How often it is told that somebody goes on.
const AGAIN: i64 = 60 * SECOND;

/// A way of attacking, as MITRE ATT&CK names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, ToJson)]
pub struct Technique {
    /// Its number.
    pub id: &'static str,
    /// Its name.
    pub name: &'static str,
    /// What it is for.
    pub tactic: &'static str,
}

const EXPLOIT: Technique = Technique { id: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access" };
const SCAN: Technique = Technique { id: "T1595", name: "Active Scanning", tactic: "Reconnaissance" };
const FLOOD: Technique = Technique { id: "T1499", name: "Endpoint Denial of Service", tactic: "Impact" };
const PROXY: Technique = Technique { id: "T1090", name: "Proxy", tactic: "Command and Control" };
const PROTOCOL: Technique = Technique { id: "T1071", name: "Application Layer Protocol", tactic: "Command and Control" };
const HIJACK: Technique = Technique { id: "T1185", name: "Browser Session Hijacking", tactic: "Collection" };
const KNOWN_BAD: Technique = Technique { id: "T1583", name: "Acquire Infrastructure", tactic: "Resource Development" };

/// What a finding of this kind is a sign of.
pub fn technique(kind: &str) -> Option<Technique> {
    Some(match kind {
        "honeypot_triggered" => SCAN,
        "rate_limit" => FLOOD,
        "geoip_block" | "geofence_violation" => PROXY,
        "bot_detected" => PROTOCOL,
        "cors_violation" => HIJACK,
        "reputation_hit" | "waf_reputation_block" => KNOWN_BAD,
        "ip_mitigation" | "sqli_detected" | "xss_detected" | "generic_attack" => EXPLOIT,
        "waf_blocked" | "waf_detected" | "waf_evasion_suspected" | "waf_advisory" => EXPLOIT,
        _ => return None,
    })
}

/// Whether a finding is held against the client. One that nobody acted on may
/// be a mistake of the rule, and a refusal that follows from an earlier one
/// says nothing new.
pub fn is_held(kind: &str, outcome: Outcome) -> bool {
    match kind {
        "ip_mitigation" | "waf_reputation_block" | "reputation_hit" => false,
        "honeypot_triggered" | "waf_evasion_suspected" => true,
        _ => outcome == Outcome::Blocked,
    }
}

/// Whether it is about who somebody is or how much they ask for. Nobody is an
/// attacker for that alone, however often it happens.
fn is_policy(kind: &str) -> bool {
    matches!(kind, "rate_limit" | "geoip_block" | "geofence_violation" | "bot_detected" | "cors_violation")
}

/// A finding that counts.
#[derive(Clone, Debug, Default)]
pub struct Signal {
    /// The finding's name.
    pub id: String,
    /// What it is.
    pub kind: String,
    /// How bad it is.
    pub severity: Severity,
    /// The same as a number.
    pub score: f64,
    /// The client's address.
    pub client: String,
    /// What its requests look like.
    pub print: String,
    /// Its country.
    pub country: String,
    /// When the first was, in microseconds since 1970, and the last.
    pub at: (i64, i64),
    /// How many requests it was found in.
    pub hits: i64,
}

impl Signal {
    /// One of `finding`, which is the client's of a row that it became.
    pub fn of(finding: &Finding) -> Self {
        Self { kind: finding.kind.to_string(), severity: finding.severity, score: finding.score, ..Self::default() }
    }
}

/// Findings that belong together.
#[derive(Clone, Debug, PartialEq, ToJson)]
pub struct Incident {
    /// Names it. It keeps its name as long as it goes on.
    pub id: String,
    /// Whose doing it is: an address, or the /64 of one.
    #[json(rename = "sourceKey")]
    pub who: String,
    /// The first of their addresses.
    #[json(rename = "sourceIp")]
    pub client: String,
    /// All of them.
    #[json(rename = "sourceIps")]
    pub clients: Vec<String>,
    /// What their requests look like.
    #[json(rename = "fingerprint")]
    pub print: String,
    /// When it began.
    #[json(rename = "firstSeen")]
    pub first: String,
    /// When the last request was.
    #[json(rename = "lastSeen")]
    pub last: String,
    /// The worst of it.
    pub severity: &'static str,
    /// The findings' points together.
    pub score: f64,
    /// How many requests.
    #[json(rename = "signalCount")]
    pub count: i64,
    /// What was found.
    #[json(rename = "signalTypes")]
    pub kinds: Vec<String>,
    /// What that is a sign of.
    pub techniques: Vec<Technique>,
    /// From where.
    pub countries: Vec<String>,
}

/// What is known of one client.
#[derive(Debug, Default)]
struct Case {
    signals: VecDeque<Signal>,
    last: i64,
    /// The incident it has become, when it did, and when that was last told.
    open: Option<(String, i64, i64)>,
}

impl Case {
    fn is_over(&self, now: i64) -> bool {
        self.last < now - WINDOW
    }

    fn is_incident(&self) -> bool {
        let count: i64 = self.signals.iter().map(|signal| signal.hits).sum();
        count >= LEAST && self.signals.iter().any(|signal| !is_policy(&signal.kind))
    }

    fn incident(&self, who: &str, (id, began): (&str, i64)) -> Incident {
        let all = |of: fn(&Signal) -> &String| {
            let mut all: Vec<_> = self.signals.iter().map(of).filter(|text| !text.is_empty()).cloned().collect();
            all.sort_unstable();
            all.dedup();
            all
        };
        let first = |of: fn(&Signal) -> &String| self.signals.iter().map(of).find(|text| !text.is_empty()).cloned();
        let kinds = all(|signal| &signal.kind);
        let mut techniques: Vec<_> = kinds.iter().filter_map(|kind| technique(kind)).collect();
        techniques.sort_unstable();
        techniques.dedup();
        Incident {
            id: id.to_owned(),
            who: who.to_owned(),
            client: first(|signal| &signal.client).unwrap_or_default(),
            clients: all(|signal| &signal.client),
            print: first(|signal| &signal.print).unwrap_or_default(),
            first: written(began),
            last: written(self.last),
            severity: self.signals.iter().map(|signal| signal.severity).max().unwrap_or_default().name(),
            score: self.signals.iter().map(|signal| signal.score).sum(),
            count: self.signals.iter().map(|signal| signal.hits).sum(),
            kinds,
            techniques,
            countries: all(|signal| &signal.country),
        }
    }

    /// The incident, if there is one that has to be told now.
    fn judge(&mut self, who: &str, now: i64) -> Result<Option<Incident>> {
        if !self.is_incident() {
            return Ok(None);
        }
        let (id, began) = match &self.open {
            Some((_, _, told)) if now - told < AGAIN => return Ok(None),
            Some((id, began, _)) => (id.clone(), *began),
            None => (secret::identifier()?, self.signals.iter().map(|signal| signal.at.0).min().unwrap_or(now)),
        };
        let incident = self.incident(who, (&id, began));
        self.open = Some((id, began, now));
        Ok(Some(incident))
    }
}

/// The clients about whom something was found lately.
#[derive(Debug, Default)]
pub struct Cases(HashMap<String, Case>);

impl Cases {
    /// Adds a finding about `who`, of whom there are `most` at the most, with
    /// so many findings each. An incident comes back when there is one to
    /// tell.
    ///
    /// # Errors
    /// When the system has no random numbers.
    pub fn add(&mut self, who: &str, signal: Signal, most: (usize, usize), now: i64) -> Result<Option<Incident>> {
        if !self.0.contains_key(who) && self.0.len() >= most.0 {
            self.make_room(most.0);
        }
        let case = self.0.entry(who.to_owned()).or_default();
        if case.is_over(now) {
            *case = Case::default();
        }
        case.signals.retain(|signal| signal.at.1 >= now - WINDOW);
        if case.signals.len() >= most.1 {
            case.signals.pop_front();
        }
        case.last = case.last.max(signal.at.1);
        case.signals.push_back(signal);
        case.judge(who, now)
    }

    /// The finding `id` about `who` is one of `hits` requests by now, of which
    /// the last was at `last`.
    ///
    /// # Errors
    /// As [`Self::add`].
    pub fn count(&mut self, who: &str, (id, hits, last): (&str, i64, i64), now: i64) -> Result<Option<Incident>> {
        let Some(case) = self.0.get_mut(who) else { return Ok(None) };
        let Some(signal) = case.signals.iter_mut().find(|signal| signal.id == id) else { return Ok(None) };
        (signal.hits, signal.at.1) = (hits, last);
        case.last = case.last.max(last);
        case.judge(who, now)
    }

    /// Forgets whom nothing was found about lately.
    pub fn tidy(&mut self, now: i64) {
        self.0.retain(|_, case| !case.is_over(now));
    }

    /// Lets go of an eighth: those who have done the least, and of them those
    /// who did it the longest ago. A crowd does not hide who is at work.
    fn make_room(&mut self, most: usize) {
        let mut all: Vec<_> = self.0.iter().map(|(who, case)| (case.open.is_some(), case.last, who.clone())).collect();
        let gone = (most / 8).clamp(1, all.len().max(1));
        if gone < all.len() {
            all.select_nth_unstable(gone);
        }
        for (_, _, who) in all.iter().take(gone) {
            self.0.remove(who);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOST: (usize, usize) = (16, 4);

    fn signal(id: &str, kind: &str, at: i64) -> Signal {
        let client = "203.0.113.7".to_owned();
        Signal { id: id.into(), kind: kind.into(), score: 10.0, client, at: (at, at), hits: 1, ..Signal::default() }
    }

    #[test]
    fn what_belongs_together_is_one_incident_as_long_as_it_goes_on() -> Result<()> {
        let mut cases = Cases::default();
        let mut add = |id: &str, kind, at: i64| cases.add("who", signal(id, kind, at * SECOND), MOST, at * SECOND);
        assert!(add("a", "waf_blocked", 1)?.is_none() && add("b", "honeypot_triggered", 2)?.is_none());
        let first = add("c", "waf_blocked", 3)?.unwrap_or_else(Cases::none);
        assert_eq!((first.count, first.score, first.first.as_str()), (3, 30.0, "1970-01-01T00:00:01.000000Z"));
        assert_eq!(first.kinds, ["honeypot_triggered", "waf_blocked"]);
        assert_eq!(first.techniques, [EXPLOIT, SCAN]);
        assert!(add("d", "waf_blocked", 30)?.is_none(), "it was told just now");
        let later = add("e", "waf_blocked", 90)?.unwrap_or_else(Cases::none);
        assert_eq!((later.id == first.id, later.first == first.first, later.count), (true, true, 4));
        // After a while it is another one, and begins at nothing.
        assert!(add("f", "waf_blocked", 400)?.is_none() && add("g", "waf_blocked", 401)?.is_none());
        let other = add("h", "waf_blocked", 402)?.unwrap_or_else(Cases::none);
        assert!(other.count == 3 && other.id != first.id);
        Ok(())
    }

    impl Cases {
        fn none() -> Incident {
            Case::default().incident("", ("", 0))
        }
    }

    #[test]
    fn a_limit_alone_makes_nobody_an_attacker() -> Result<()> {
        let mut cases = Cases::default();
        for id in ["a", "b", "c", "d"] {
            assert!(cases.add("who", signal(id, "rate_limit", 1), MOST, 1)?.is_none());
        }
        assert!(cases.add("who", signal("e", "waf_blocked", 1), MOST, 1)?.is_some());
        Ok(())
    }

    #[test]
    fn a_finding_counts_for_every_request_it_was_in() -> Result<()> {
        let mut cases = Cases::default();
        assert!(cases.add("who", signal("a", "waf_blocked", 1), MOST, 1)?.is_none());
        assert!(cases.count("who", ("a", 2, 2), 2)?.is_none());
        assert!(cases.count("other", ("a", 9, 2), 2)?.is_none() && cases.count("who", ("b", 9, 2), 2)?.is_none());
        assert_eq!(cases.count("who", ("a", 3, 2), 2)?.map(|incident| incident.count), Some(3));
        cases.tidy(3 + WINDOW);
        assert!(cases.0.is_empty());
        Ok(())
    }

    #[test]
    fn a_crowd_does_not_hide_who_is_at_work() -> Result<()> {
        let mut cases = Cases::default();
        for id in ["a", "b", "c"] {
            cases.add("who", signal(id, "waf_blocked", 1), MOST, 1)?;
        }
        for n in 2..200 {
            cases.add(&n.to_string(), signal("x", "waf_blocked", n), MOST, n)?;
            assert!(cases.0.len() <= MOST.0);
        }
        assert!(cases.0.contains_key("who") && cases.0.contains_key("199"));
        Ok(())
    }

    #[test]
    fn only_what_somebody_did_and_that_was_acted_on_is_held_against_them() {
        for (kind, outcome, is) in [
            ("waf_blocked", Outcome::Blocked, true),
            ("waf_detected", Outcome::Detected, false),
            ("sqli_detected", Outcome::Detected, false),
            ("waf_evasion_suspected", Outcome::Detected, true),
            ("honeypot_triggered", Outcome::Detected, true),
            ("ip_mitigation", Outcome::Blocked, false),
            ("waf_reputation_block", Outcome::Blocked, false),
        ] {
            assert_eq!(is_held(kind, outcome), is, "{kind}");
        }
    }
}
