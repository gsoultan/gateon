// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The firewall on a `WebSocket`: each message is judged like the body of the
//! request that opened it, before the backend gets it.

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;

use gateon_waf::gwaf::{Decision, Transaction};
use kinetio_http::Request;

use super::Traffic;
use super::draft::Draft;
use super::notes::{Notes, refused};
use super::walls::{ATTACK, FORM, ODD, finding, is_held_against, is_observed, threat};
use crate::domain::socket::{BUSY, LARGE, Messages, Next, REFUSED};
use crate::domain::threat::{Finding, Outcome, Place, Severity};
use crate::usecase::{Fault, Head, Listener, Noted, Read, Wall};

/// What the operator is told first.
const WHERE: &str = "In a WebSocket message: ";

/// The firewalls that read what a client says over one connection.
pub struct Ears<'a> {
    traffic: &'a Traffic,
    req: &'a Request<'a>,
    draft: &'a Draft<'a>,
    walls: &'a [&'a Wall],
    route: &'a str,
    messages: Cell<Messages>,
}

/// What an application on a `WebSocket` is told in: it does not say so
/// itself.
fn kind(said: &[u8]) -> &'static [u8] {
    match said.iter().find(|byte| !b" \t\r\n".contains(byte)) {
        Some(b'{' | b'[') => b"application/json",
        _ => b"text/plain",
    }
}

impl<'a> Ears<'a> {
    /// Those of a request that asks for another protocol.
    pub fn new(traffic: &'a Traffic, req: &'a Request<'a>, draft: &'a Draft<'a>, walls: &'a [&'a Wall], route: &'a str) -> Self {
        let most = |is_strict: bool| {
            let those = walls.iter().filter(move |wall| !is_strict || !wall.how.is_watching());
            those.filter_map(|wall| wall.how.socket)
        };
        // One that only watches has nobody hang up.
        let strict = most(true).min();
        let messages = Messages::new(strict.or_else(|| most(false).max()).unwrap_or(0), strict.is_none());
        Self { traffic, req, draft, walls, route, messages: Cell::new(messages) }
    }

    async fn all(&self, messages: &mut Messages, mut said: &[u8], on: &mut Vec<u8>) -> Result<(), u16> {
        loop {
            match messages.next(&mut said, on) {
                Ok(Next::More) => return Ok(()),
                Ok(Next::Unread) => self.odd(None, "it is larger than what is read, and was let through unread"),
                Ok(Next::Read(mut message)) => {
                    message.said = self.judged(message.said).await?;
                    messages.pass(message, on);
                }
                Err(code) => {
                    self.odd(Some(code), if code == LARGE { "it is larger than what is read" } else { "it is no such message" });
                    return Err(code);
                }
            }
        }
    }

    /// Tells what is odd about what was said whatever it says, and how it
    /// was hung up over that.
    fn odd(&self, code: Option<u16>, why: &str) {
        let mut told = Notes::default();
        for wall in self.walls {
            told.note(Some(Noted::odd(&wall.book, code, (FORM, &format!("{WHERE}{why}")))));
        }
        let outcome = if code.is_some() { Outcome::Blocked } else { Outcome::Detected };
        told.find(Finding {
            outcome,
            advice: "If this is a client of yours, raise the limit for messages of its route.".into(),
            ..refused(FORM, "protocol", Severity::Medium, format!("{WHERE}{why}."))
        });
        told.push(("what came over a WebSocket is odd", why.to_owned()));
        told.write(self.traffic, self.req, self.draft.is_tls, (self.draft.client, self.route));
        if code.is_some() {
            self.traffic.control.fault(self.draft.client, Fault::Oddity, ODD);
        }
    }

    /// Has every firewall read it. Gives it back if all let it through.
    async fn judged(&self, mut said: Vec<u8>) -> Result<Vec<u8>, u16> {
        for wall in self.walls {
            let (seen, decision) = self.head(wall, &said);
            self.decided(wall, &seen, &decision, &said)?;
            let (places, most) = self.traffic.control.room_for_rules();
            let (body, read) = wall.read(Box::new(seen), said, places, most).await;
            said = body;
            let Read::Done(seen, decision, _turn) = read else { return Err(BUSY) };
            self.decided(wall, &seen, &decision, &said)?;
        }
        Ok(said)
    }

    fn head(&self, wall: &Wall, said: &[u8]) -> (Transaction, Decision) {
        let path = self.req.path();
        let host = self.req.header("host").unwrap_or_default();
        let all = [("Host", host.as_bytes()), ("Content-Type", kind(said))];
        let mut headers = all.iter().copied();
        let head = Head {
            method: self.draft.method(),
            // What was asked for was judged with the request.
            target: path.as_bytes(),
            path: &self.draft.path.routed,
            protocol: "HTTP/1.1",
            client: self.draft.client,
            reputation: 100.0 - self.traffic.control.threat(self.draft.client),
            headers: &mut headers,
            host,
            amp: "",
        };
        wall.begin(head)
    }

    /// Does what the firewall decided, and writes it down at once: a
    /// connection may be open for hours.
    fn decided(&self, wall: &Wall, seen: &Transaction, decision: &Decision, said: &[u8]) -> Result<(), u16> {
        let mut told = Notes::default();
        let outcome = if decision.is_blocked() { Outcome::Blocked } else { Outcome::Detected };
        let whole = |_, _: &str| Some(String::from_utf8_lossy(said).into_owned());
        told.note(Noted::of(&wall.book, (decision, outcome), seen, whole));
        if decision.is_blocked() || is_observed(decision) {
            let found = threat(decision, seen, false);
            let fields = seen.matches().map(|one| (one.rule.derived_from.unwrap_or(one.rule.id).0, one.key.to_vec()));
            let place = decision.finding().and_then(|finding| Place::of(finding.path(), fields));
            told.find(Finding { details: format!("{WHERE}{}", found.details), place, ..found });
            let what = if decision.is_blocked() { "refused" } else { "would have refused" };
            told.push(("the firewall read a WebSocket message", format!("it {what} it: {}", finding(decision))));
        }
        told.write(self.traffic, self.req, self.draft.is_tls, (self.draft.client, self.route));
        if !decision.is_blocked() {
            return Ok(());
        }
        if is_held_against(decision) {
            self.traffic.control.fault(self.draft.client, Fault::Attack, ATTACK);
        }
        Err(REFUSED)
    }
}

impl Listener for Ears<'_> {
    fn hear<'a>(&'a self, said: &'a [u8], on: &'a mut Vec<u8>) -> Pin<Box<dyn Future<Output = Result<(), u16>> + 'a>> {
        Box::pin(async move {
            let mut messages = self.messages.take();
            let done = self.all(&mut messages, said, on).await;
            self.messages.set(messages);
            done
        })
    }
}
