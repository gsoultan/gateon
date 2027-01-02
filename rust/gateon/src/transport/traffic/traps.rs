// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What waits for whoever looks for a way in.

use std::net::IpAddr;

use beerus::Level;
use kinetio::time::sleep;
use kinetio_http::{Request, StatusCode};

use super::Traffic;
use super::chain::Passage;
use super::filter::Place;
use super::notes::refused;
use super::outlet::After;
use super::reply::Said;
use crate::domain::policy::{Change, Tarpit};
use crate::domain::threat::{Finding, Severity};
use crate::domain::trap::{Decoys, caught, is_led, own_link};
use crate::usecase::{Fault, Plan};

/// What falling for a decoy counts for.
const FELL: f64 = 50.0;
/// How many a core has nonsense for at once.
const TEASED: usize = 32;
/// What kind of answer something is that can be read as bytes only.
const BYTES: (&str, &str) = ("Content-Type", "application/octet-stream");

fn forbidden() -> Said {
    Said::text(StatusCode::FORBIDDEN, "Forbidden\n")
}

fn fell(details: String) -> Finding {
    refused("honeypot_triggered", "deception", Severity::High, details)
}

impl Traffic {
    /// Refuses a request that fell for something, and whoever sent it for a
    /// while: unless it was only led there by a page of another site.
    pub(super) fn trapped(&self, req: &Request<'_>, client: IpAddr, what: &str) -> (Said, Finding) {
        let is_led = is_led(|name| super::first(req, name));
        let ban = if is_led { None } else { self.control.ban(client) };
        let after = match ban {
            Some(ban) => format!("turned away for {} minutes", ban.as_secs() / 60),
            None if is_led => "not held against them: another site's page sent it".into(),
            None => "never turned away".into(),
        };
        let about: [(&str, &dyn std::fmt::Display); 4] =
            [("client", &client), ("path", &req.path()), ("trap", &what), ("client_is", &after)];
        self.control.log_of_request(Level::Warn, "somebody fell for a trap", &about);
        (forbidden(), fell(format!("It came for {what}, which nobody has a reason to do: {after}.")))
    }

    /// Nonsense for an attacker to read, as long as there is room for that.
    fn nonsense(&self) -> Option<Said> {
        let place = Place::of(&self.teased, TEASED)?;
        let said = Said::nothing(StatusCode::OK).with(BYTES.0, BYTES.1).with("Cache-Control", "no-store");
        Some(Said { drip: Some(place), ..said })
    }

    /// As [`Self::trapped`], with what the gateway's decoys do with them.
    pub(super) fn decoyed(&self, req: &Request<'_>, client: IpAddr, (decoys, what): (&Decoys, &str)) -> (Said, Finding) {
        let is_known = self.control.threat(client) >= FELL;
        let (said, finding) = self.trapped(req, client, what);
        (if decoys.is_teasing && is_known { self.nonsense().unwrap_or(said) } else { said }, finding)
    }
}

impl<'a> Passage<'a> {
    /// Has an answer get what the gateway's decoys are.
    pub(super) fn bait(&mut self, plan: &'a Plan) {
        if let Some((name, token)) = &plan.decoys.canary {
            self.after.push(After::Named(name, token));
        }
        self.lure.push_str(&plan.decoys.lure);
        if plan.is_luring {
            self.lure.push_str(&own_link(self.traffic.name()));
        }
    }

    /// Passes `honeypot`.
    pub(super) fn unbaited(&mut self, traps: &[String]) -> Result<(), Said> {
        let Some(trap) = caught(&self.draft.path.routed, traps) else { return Ok(()) };
        let (said, finding) = self.traffic.trapped(self.req, self.draft.client, trap);
        self.told.find(finding);
        Err(said)
    }

    /// Passes `deception`.
    pub(super) fn undeceived(&mut self, decoys: &'a Decoys) -> Result<(), Said> {
        if let Some(what) = decoys.caught(&self.draft.path.routed, |name| super::first(self.req, name)) {
            let client = self.draft.client;
            let is_known = self.traffic.control.threat(client) >= FELL;
            self.traffic.control.fault(client, Fault::Trap, FELL);
            self.told.push(("somebody fell for a decoy", format!("{client} came for {what}")));
            self.told.find(fell(format!("It came for {what}, which nobody has a reason to do.")));
            let nonsense = if decoys.is_teasing && is_known { self.traffic.nonsense() } else { None };
            return Err(nonsense.unwrap_or_else(forbidden));
        }
        if let Some((name, token)) = &decoys.canary {
            self.after.push(After::Named(name, token));
        }
        self.lure.push_str(&decoys.lure);
        Ok(())
    }

    /// Has the page that is asked for, if it is one, get what nobody sees.
    /// It is put in before anything else is done to the page.
    pub(super) fn baited(&mut self) {
        let is_page = super::first(self.req, "accept").is_some_and(|accept| accept.contains("text/html"));
        if self.lure.is_empty() || !is_page {
            return;
        }
        // Nothing can be put in what is compressed.
        self.draft.set("Accept-Encoding", Change::Remove);
        self.after.push(After::Lure(std::mem::take(&mut self.lure)));
    }

    /// Passes `tarpit`.
    pub(super) async fn held_up(&self, tarpit: &Tarpit) {
        if let Some(wait) = tarpit.wait_of(self.traffic.control.threat(self.draft.client)) {
            sleep(wait).await;
        }
    }
}
