// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The firewall on the way of a request.

use std::borrow::Cow;

use gateon_waf::builtin::built_in;
use gateon_waf::gwaf::{Decision, Reason, TargetKind, Transaction};
use kinetio_http::{StatusCode, Version};

use super::chain::Passage;
use super::draft;
use super::notes::{points, refused};
use super::reply::Said;
use super::screen::Eye;
use crate::domain::cause::Cause;
use crate::domain::fingerprint::apart;
use crate::domain::policy::Change;
use crate::domain::suspicion::{MEASURED, SAMPLE, broken, hidden, is_forged, is_no_browser, is_noise};
use crate::domain::threat::{Finding, Outcome, Place, Severity};
use crate::usecase::{Body, Fault, Head, Held, Noted, Read, Settings, Wall, is_repeated};

/// What everybody is told who is refused. It does not say which rule it was:
/// an attacker would try until it says nothing.
const REFUSED: &str = "Forbidden by Security Policy\n";
/// What an attack counts for, and a request that is only odd.
pub const ATTACK: f64 = 50.0;
pub const ODD: f64 = 5.0;
/// A reputation from which a client is known to be good.
const GOOD: f64 = 90.0;

/// What is told who is refused with this status.
pub fn refusal(status: u16) -> Said {
    Said::text(StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN), REFUSED)
}

fn busy() -> Said {
    Said::text(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable\n").with("Retry-After", "2").because(Cause::Busy)
}

fn protocol(version: Version) -> &'static str {
    match version {
        Version::Http10 => "HTTP/1.0",
        Version::Http11 => "HTTP/1.1",
        Version::Http2 => "HTTP/2.0",
        _ => "HTTP/3.0",
    }
}

/// What is wrong with the form of a request, and what is as even as noise.
pub const FORM: &str = "protocol_violation";
const NOISE: &str = "fast_path_entropy";
/// How many rules are told of one request.
const TOLD: usize = 16;

/// What the dashboard calls a request that a firewall found something in.
fn kind(decision: &Decision, category: &str, is_narrow: bool) -> &'static str {
    match category {
        _ if decision.is_blocked() => {
            if is_repeated(decision) {
                "waf_reputation_block"
            } else {
                "waf_blocked"
            }
        }
        "sqli" if is_narrow => "sqli_detected",
        "xss" if is_narrow => "xss_detected",
        _ if is_narrow => "generic_attack",
        _ => "waf_detected",
    }
}

fn graded(severity: gateon_waf::gwaf::Severity) -> Severity {
    use gateon_waf::gwaf::Severity as Of;
    match severity {
        Of::Critical => Severity::Critical,
        Of::Error => Severity::High,
        Of::Warning => Severity::Medium,
        _ => Severity::Low,
    }
}

/// What to do about it.
fn advice(decision: &Decision) -> Cow<'static, str> {
    let Some(rule) = decision.finding().map(gateon_waf::gwaf::Finding::rule) else {
        return "If this is a request your application takes, raise the limit it met.".into();
    };
    match decision.reason() {
        Reason::Schema => "If this is a request your API takes, the route's OpenAPI document is narrower than the API: change \
                           the document. If it is not, there is nothing to do."
            .into(),
        _ if !decision.is_blocked() => "It was let through. See whether requests like this one are yours before the firewall \
                                        refuses them."
            .into(),
        Reason::Threshold => format!(
            "No single rule refused it, but {} points of several together. See what each found before you make an exception: \
             one alone may mean nothing.",
            decision.score()
        )
        .into(),
        _ => format!(
            "Rule {} refused it. If this is a request of yours, make an exception for this path and field only, and leave \
             the rule on.",
            rule.derived_from.unwrap_or(rule.id)
        )
        .into(),
    }
}

/// The family of a rule: what the list of rules says, or else its first tag.
fn family(rule: &gateon_waf::gwaf::Rule) -> String {
    let listed = built_in(rule.derived_from.unwrap_or(rule.id).0).map(|rule| rule.category);
    let tag = || rule.tags.first().map(|tag| tag.strip_prefix("attack-").unwrap_or(tag));
    listed.or_else(tag).unwrap_or("general").to_ascii_lowercase()
}

/// A decision as the dashboard shows it.
pub fn threat(decision: &Decision, seen: &Transaction, is_narrow: bool) -> Finding {
    let found = decision.finding();
    let (mut rules, mut texts) = (Vec::new(), Vec::new());
    let (mut severity, mut category) = (Severity::Low, None);
    for rule in found.map(gateon_waf::gwaf::Finding::rule).into_iter().chain(seen.matches().map(|one| one.rule)) {
        let id = rule.derived_from.unwrap_or(rule.id).0;
        severity = severity.max(graded(rule.severity));
        category = category.or_else(|| Some(family(rule)));
        if rules.len() < TOLD && !rules.contains(&id) {
            rules.push(id);
            texts.push(rule.msg.to_string());
        }
    }
    let (category, severity) = match decision.reason() {
        Reason::Schema => ("api_schema".to_owned(), Severity::Low),
        _ => (category.unwrap_or_else(|| "general".to_owned()), severity),
    };
    if let (Some(first), Some(found)) = (texts.first_mut(), found) {
        first.push_str(&format!(" in {}", found.target()));
        if !found.key().is_empty() {
            first.push_str(&format!(" {:?}", String::from_utf8_lossy(found.key())));
        }
    }
    let mut details = if texts.is_empty() {
        format!("The firewall could not judge it ({})", decision.reason().name())
    } else {
        texts.join("; ")
    };
    decision.detail().into_iter().for_each(|more| details.push_str(&format!(" ({more})")));
    Finding {
        kind: kind(decision, &category, is_narrow).into(),
        category: category.into(),
        severity,
        score: points(severity),
        details,
        advice: advice(decision),
        rules,
        outcome: if decision.is_blocked() { Outcome::Blocked } else { Outcome::Detected },
        ..Finding::default()
    }
}

/// What was found and where, for the operator. What the client sent is not
/// in it but for the names it gave.
pub fn finding(decision: &Decision) -> String {
    let place = |found: &gateon_waf::gwaf::Finding| format!(" in {} {:?}", found.target(), String::from_utf8_lossy(found.key()));
    format!("{decision}{}", decision.finding().map(place).unwrap_or_default())
}

/// Whether nothing was refused only because nothing is.
pub fn is_observed(decision: &Decision) -> bool {
    !decision.is_blocked() && !matches!(decision.reason(), Reason::NoMatch)
}

/// Whether it says something of who sent it. Who sends what the API does not
/// take may only be a version behind, and what was held against somebody
/// already is not held twice.
pub fn is_held_against(decision: &Decision) -> bool {
    !matches!(decision.reason(), Reason::Schema | Reason::Limit | Reason::Budget) && !is_repeated(decision)
}

impl<'a> Passage<'a> {
    /// Passes `waf`, and those that only watch for attacks.
    pub(super) async fn walled(&mut self, wall: &'a Wall) -> Result<(), Said> {
        if !wall.lesson.is_none() {
            self.lesson = Some(&wall.lesson);
        }
        if let Some(rate) = wall.advice {
            self.noticed.get_or_insert_default().rate = rate;
        }
        if wall.is_passed {
            return Ok(());
        }
        let how = &wall.how;
        let client = self.draft.client;
        let reputation = 100.0 - self.traffic.control.threat(client);
        if !how.is_narrow()
            && let Some((status, kind, why)) = self.flaw(how, reputation)
        {
            self.odd(wall, (status, kind), why)?;
        }
        let (seen, decision) = self.head(wall, reputation);
        self.decided(wall, &seen, &decision)?;
        let body = self.body_for(wall, reputation).await?;
        let (control, kept) = (&self.traffic.control, self.draft.body != Body::None && !body.is_empty());
        let (places, most) = control.room_for_rules();
        let (body, read) = wall.read(Box::new(seen), body, places, most).await;
        if kept {
            self.body.put(body);
        }
        // Not even an open firewall lets those through: who wants to get past
        // it would only have to send many.
        let Read::Done(seen, decision, turn) = read else { return Err(busy()) };
        self.decided(wall, &seen, &decision)?;
        if !how.is_narrow() {
            self.draft.set("X-Gateon-Reputation", Change::Set(format!("{reputation:.0}")));
            if let Some(print) = draft::print(self.req, control, self.draft.is_tls) {
                self.draft.set("X-Gateon-Fingerprint", Change::Set(apart(&print).1.to_owned()));
            }
        }
        if how.socket.is_some() && self.draft.is_upgrade {
            // What is packed could not be read.
            self.draft.set("Sec-WebSocket-Extensions", Change::Remove);
            self.ears.push(wall);
        }
        if how.response_body.is_some() {
            self.eyes.push(Eye::new(wall, seen, turn));
        }
        Ok(())
    }

    /// What is wrong with the request whatever it says.
    fn flaw(&self, how: &Settings, reputation: f64) -> Option<(u16, &'static str, String)> {
        let headers = || self.req.headers().iter().map(|header| (header.name, header.value));
        if how.checks_form
            && let Some((status, why)) = broken(self.draft.method(), &how.methods, headers())
        {
            return Some((status, FORM, why.into()));
        }
        if let Some((name, bits)) = how.entropy.and_then(|most| hidden(headers(), leeway(most, reputation))) {
            return Some((403, NOISE, format!("the header {name} is as even as noise: {bits:.2} bits for a byte")));
        }
        let header = |name: &str| super::first(self.req, name);
        let is_http1 = matches!(self.req.version(), Version::Http10 | Version::Http11);
        let agent = header("user-agent").filter(|_| how.checks_browsers).unwrap_or_default();
        if let Some(why) = is_no_browser(agent, is_http1, |name| header(name).is_some()) {
            return Some((403, "fast_path_fingerprint", why.into()));
        }
        header("authorization")
            .is_some_and(is_forged)
            .then(|| (403, "fast_path_malformed_token", "the bearer is no token of the kind it says".into()))
    }

    /// Refuses a request that is odd, unless the firewall only watches.
    fn odd(&mut self, wall: &Wall, (status, kind): (u16, &'static str), why: String) -> Result<(), Said> {
        let is_watching = wall.how.is_watching();
        self.told.note(Some(Noted::odd(&wall.book, (!is_watching).then_some(status), (kind, &why))));
        self.told.find(Finding {
            outcome: if is_watching { Outcome::Detected } else { Outcome::Blocked },
            advice: "If this is a client of yours, switch the check off for its route, or raise its limit.".into(),
            ..refused(kind, "protocol", Severity::Medium, format!("What it sent is odd: {why}."))
        });
        if is_watching {
            self.told.push(("the firewall would have refused a request", why));
            return Ok(());
        }
        self.told.push(("the firewall refused a request", why));
        self.traffic.control.fault(self.draft.client, Fault::Oddity, ODD);
        Err(refusal(status))
    }

    fn head(&self, wall: &Wall, reputation: f64) -> (Transaction, Decision) {
        // What comes as text in base64 has been read, and is what it says.
        let kind = self.draft.header("content-type").unwrap_or_default();
        let mut headers = self.req.headers().iter().map(|header| {
            let is_kind = header.name.eq_ignore_ascii_case("content-type");
            (header.name, if is_kind { kind.as_bytes() } else { header.value })
        });
        let query = self.req.query().unwrap_or_default();
        let amp = query.split('&').find_map(|pair| pair.strip_prefix("__amp_source_origin=")).unwrap_or_default();
        let amp = beerus::httpx::percent_decode(amp, true).unwrap_or_default();
        wall.begin(Head {
            method: self.draft.method(),
            target: self.req.target().as_bytes(),
            path: &self.draft.path.routed,
            protocol: protocol(self.req.version()),
            client: self.draft.client,
            reputation,
            headers: &mut headers,
            host: self.req.header("host").unwrap_or_default(),
            amp: &amp,
        })
    }

    /// Whether it is a push of git, or a fetch: what those send is packed, and
    /// often larger than any other body.
    fn is_git(&self) -> bool {
        let kind = self.draft.header("content-type").unwrap_or_default();
        ["git-receive-pack", "git-upload-pack"].iter().any(|what| {
            let is_kind = kind.strip_prefix("application/x-").and_then(|kind| kind.strip_suffix("-request")) == Some(what);
            is_kind && self.draft.path.sent.ends_with(what)
        })
    }

    /// The body, for the firewall to read; empty when it is not to.
    async fn body_for(&mut self, wall: &Wall, reputation: f64) -> Result<Vec<u8>, Said> {
        let how = &wall.how;
        if self.draft.body == Body::None || (how.has_git && reputation > GOOD && self.is_git()) {
            return Ok(Vec::new());
        }
        match self.whole(how.request_body as u64).await? {
            Held::Whole => {}
            Held::NoRoom if how.is_watching() => return Ok(Vec::new()),
            Held::NoRoom => return Err(busy()),
            Held::TooLarge => {
                let why = format!("its body is larger than the {} bytes that are read", how.request_body);
                if how.is_open() {
                    self.told.note(Some(Noted::odd(&wall.book, None, (FORM, &why))));
                    self.told.push(("the firewall let a request through unread", why));
                } else {
                    self.odd(wall, (413, FORM), why)?;
                }
                return Ok(Vec::new());
            }
        }
        let body = self.body.take();
        let most = how.entropy.filter(|_| how.measures_bodies && (body.len() as u64) < MEASURED);
        let most = most.map(|most| leeway(most, reputation) + self.more_for_kind());
        let bits = most.and_then(|most| is_noise(body.get(..body.len().min(SAMPLE)).unwrap_or_default(), most));
        if let Some(bits) = bits {
            self.odd(wall, (403, NOISE), format!("the body is as even as noise: {bits:.2} bits for a byte"))?;
        }
        Ok(body)
    }

    /// What has a form of its own has more different characters than a text.
    fn more_for_kind(&self) -> f64 {
        let kind = self.draft.header("content-type").unwrap_or_default().to_ascii_lowercase();
        if ["json", "xml", "form"].iter().any(|of| kind.contains(of)) { 0.2 } else { 0.0 }
    }

    /// The whole of the value a firewall found something in, when it is at
    /// hand.
    fn value_of(&self, target: TargetKind, name: &str) -> Option<String> {
        match target {
            TargetKind::RequestHeaders => super::first(self.req, name).map(str::to_owned),
            TargetKind::Args | TargetKind::ArgsGet => {
                let pairs = self.req.query()?.split('&').filter_map(|pair| pair.split_once('='));
                let read = |text: &str| beerus::httpx::percent_decode(text, true).map(|text| text.to_string());
                let values = pairs.filter(|(key, _)| read(key).is_some_and(|key| key == name));
                Some(values.filter_map(|(_, value)| read(value)).collect::<Vec<_>>().join("\n"))
            }
            TargetKind::RequestUri | TargetKind::RequestLine => Some(self.req.target().to_owned()),
            _ => None,
        }
    }

    /// Where in the request something was found. The engine ends with the
    /// first rule that refuses, which reads the address as a whole before the
    /// fields in it: those it would have found it in next are told too.
    fn place(&self, decision: &Decision, seen: &Transaction) -> Option<Place> {
        let pairs = || self.req.query().unwrap_or_default().split('&').filter_map(|pair| pair.split_once('='));
        let is_harmless = |value: &str| value.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
        let odd: Vec<_> = pairs().filter(|(_, value)| !is_harmless(value)).collect();
        let odd: Vec<_> = odd.iter().filter_map(|(name, _)| beerus::httpx::percent_decode(name, true)).collect();
        let fields = seen.matches().flat_map(|one| {
            let rule = one.rule.derived_from.unwrap_or(one.rule.id).0;
            let inside = odd.iter().filter(|_| one.key.is_empty()).map(move |name| (rule, name.as_bytes().to_vec()));
            std::iter::once((rule, one.key.to_vec())).chain(inside)
        });
        Place::of(decision.finding()?.path(), fields)
    }

    /// Does what the firewall decided.
    fn decided(&mut self, wall: &Wall, seen: &Transaction, decision: &Decision) -> Result<(), Said> {
        let outcome = if decision.is_blocked() { Outcome::Blocked } else { Outcome::Detected };
        self.told.note(Noted::of(&wall.book, (decision, outcome), seen, |target, name| self.value_of(target, name)));
        if decision.is_blocked() || is_observed(decision) {
            self.told.find(Finding { place: self.place(decision, seen), ..threat(decision, seen, wall.how.is_narrow()) });
        }
        if is_observed(decision) {
            self.told.push(("the firewall would have refused a request", finding(decision)));
        }
        if !decision.is_blocked() {
            if let Some(noticed) = &mut self.noticed {
                seen.matches().for_each(|one| noticed.add(one.rule.derived_from.unwrap_or(one.rule.id).0));
                noticed.is_outside |= matches!(decision.reason(), Reason::Schema);
            }
            return Ok(());
        }
        self.told.push(("the firewall refused a request", finding(decision)));
        if is_held_against(decision) {
            let found = decision.finding().map(|found| (found.rule().id.0, found.matched()));
            self.tried = Some(self.traffic.control.tried((found, self.req.target())));
            self.traffic.control.fault(self.draft.client, Fault::Attack, ATTACK);
        }
        debug_assert!(!wall.how.is_watching());
        Err(refusal(decision.status()))
    }
}

/// How even something may be that a client sends of whom this is known.
fn leeway(most: f64, reputation: f64) -> f64 {
    if reputation > GOOD {
        most + 0.5
    } else if reputation < 20.0 {
        most - 0.5
    } else {
        most
    }
}
