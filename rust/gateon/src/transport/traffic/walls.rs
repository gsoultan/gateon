// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The firewall on the way of a request.

use gateon_waf::gwaf::{Decision, Reason, Transaction};
use kinetio_http::{StatusCode, Version};

use super::chain::Passage;
use super::reply::Said;
use super::screen::Eye;
use crate::domain::policy::Change;
use crate::domain::suspicion::{MEASURED, SAMPLE, broken, hidden, is_forged, is_no_browser, is_noise};
use crate::usecase::{Body, Head, Held, Read, Settings, Wall, is_repeated};

/// What everybody is told who is refused. It does not say which rule it was:
/// an attacker would try until it says nothing.
const REFUSED: &str = "Forbidden by Security Policy\n";
/// What an attack counts for, and a request that is only odd.
const ATTACK: f64 = 50.0;
const ODD: f64 = 5.0;
/// A reputation from which a client is known to be good.
const GOOD: f64 = 90.0;

/// What is told who is refused with this status.
pub fn refusal(status: u16) -> Said {
    Said::text(StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN), REFUSED)
}

fn busy() -> Said {
    Said::text(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable\n").with("Retry-After", "2")
}

fn protocol(version: Version) -> &'static str {
    match version {
        Version::Http10 => "HTTP/1.0",
        Version::Http11 => "HTTP/1.1",
        Version::Http2 => "HTTP/2.0",
        _ => "HTTP/3.0",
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

impl<'a> Passage<'a> {
    /// Passes `waf`, and those that only watch for attacks.
    pub(super) async fn walled(&mut self, wall: &'a Wall) -> Result<(), Said> {
        if wall.is_passed {
            return Ok(());
        }
        let how = &wall.how;
        let client = self.draft.client;
        let reputation = 100.0 - self.traffic.control.threat(client);
        if !how.is_narrow()
            && let Some((status, why)) = self.flaw(how, reputation)
        {
            self.odd(how, status, why)?;
        }
        let (seen, decision) = self.head(wall, reputation);
        self.decided(wall, &decision)?;
        let body = self.body_for(how, reputation).await?;
        let (control, kept) = (&self.traffic.control, self.draft.body != Body::None && !body.is_empty());
        let (places, most) = control.room_for_rules();
        let (body, read) = wall.read(Box::new(seen), body, places, most).await;
        if kept {
            self.body.put(body);
        }
        // Not even an open firewall lets those through: who wants to get past
        // it would only have to send many.
        let Read::Done(seen, decision, turn) = read else { return Err(busy()) };
        self.decided(wall, &decision)?;
        if !how.is_narrow() {
            self.draft.set("X-Gateon-Reputation", Change::Set(format!("{reputation:.0}")));
        }
        if how.response_body.is_some() {
            self.eyes.push(Eye::new(how, seen, turn));
        }
        Ok(())
    }

    /// What is wrong with the request whatever it says.
    fn flaw(&self, how: &Settings, reputation: f64) -> Option<(u16, String)> {
        let headers = || self.req.headers().iter().map(|header| (header.name, header.value));
        if how.checks_form
            && let Some((status, why)) = broken(self.draft.method(), &how.methods, headers())
        {
            return Some((status, why.into()));
        }
        if let Some((name, bits)) = how.entropy.and_then(|most| hidden(headers(), leeway(most, reputation))) {
            return Some((403, format!("the header {name} is as even as noise: {bits:.2} bits for a byte")));
        }
        let header = |name: &str| super::first(self.req, name);
        let is_http1 = matches!(self.req.version(), Version::Http10 | Version::Http11);
        let agent = header("user-agent").filter(|_| how.checks_browsers).unwrap_or_default();
        if let Some(why) = is_no_browser(agent, is_http1, |name| header(name).is_some()) {
            return Some((403, why.into()));
        }
        header("authorization").is_some_and(is_forged).then(|| (403, "the bearer is no token of the kind it says".into()))
    }

    /// Refuses a request that is odd, unless the firewall only watches.
    fn odd(&mut self, how: &Settings, status: u16, why: String) -> Result<(), Said> {
        if how.is_watching() {
            self.told.push(("the firewall would have refused a request", why));
            return Ok(());
        }
        self.told.push(("the firewall refused a request", why));
        self.traffic.control.fault(self.draft.client, ODD);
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
    async fn body_for(&mut self, how: &Settings, reputation: f64) -> Result<Vec<u8>, Said> {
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
                    self.told.push(("the firewall let a request through unread", why));
                } else {
                    self.odd(how, 413, why)?;
                }
                return Ok(Vec::new());
            }
        }
        let body = self.body.take();
        let most = how.entropy.filter(|_| how.measures_bodies && (body.len() as u64) < MEASURED);
        let most = most.map(|most| leeway(most, reputation) + self.more_for_kind());
        let bits = most.and_then(|most| is_noise(body.get(..body.len().min(SAMPLE)).unwrap_or_default(), most));
        if let Some(bits) = bits {
            self.odd(how, 403, format!("the body is as even as noise: {bits:.2} bits for a byte"))?;
        }
        Ok(body)
    }

    /// What has a form of its own has more different characters than a text.
    fn more_for_kind(&self) -> f64 {
        let kind = self.draft.header("content-type").unwrap_or_default().to_ascii_lowercase();
        if ["json", "xml", "form"].iter().any(|of| kind.contains(of)) { 0.2 } else { 0.0 }
    }

    /// Does what the firewall decided.
    fn decided(&mut self, wall: &Wall, decision: &Decision) -> Result<(), Said> {
        if is_observed(decision) {
            self.told.push(("the firewall would have refused a request", finding(decision)));
        }
        if !decision.is_blocked() {
            return Ok(());
        }
        self.told.push(("the firewall refused a request", finding(decision)));
        // Who sends what the API does not take may only be a version behind,
        // and what was held against somebody already is not held twice.
        if !matches!(decision.reason(), Reason::Schema | Reason::Limit | Reason::Budget) && !is_repeated(decision) {
            self.traffic.control.fault(self.draft.client, ATTACK);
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
