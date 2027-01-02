// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whom the gateway turns away by itself: who attacks again and again.
//!
//! Each of those requests was refused already. This is for the next ones,
//! which may be something that no rule knows. It ends by itself, and who was
//! let back in by a person stays in for a day.

use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use beerus::{Level, Result};

use super::accounts::now;
use super::conduct::Fault;
use super::control::Control;
use crate::data::{Block, Terms};
use crate::domain::evidence::{self, BUILDS, Enough, Evidence};
use crate::domain::incident::Incident;
use crate::domain::network::{client, is_inside};
use crate::domain::source::Source;
use crate::domain::threat::{Finding, Severity};

/// How many clients are kept an eye on.
const WATCHED: usize = 10_000;
/// How many are turned away in one turn. Who attacks on is turned away in
/// another.
const AT_ONCE: usize = 256;
/// How long an address is turned away at first, in seconds, and at the most:
/// each time is twice as long as the one before.
const ADDRESS: Terms = Terms { first: 15 * 60, most: 24 * 60 * 60 };
/// How many kinds of findings an incident needs to count against a client,
/// and to have an address turned away.
const KINDS: (usize, usize) = (2, 3);
/// What an incident costs a client's reputation, from a middling one and from
/// a bad one on.
const COSTS: (f64, f64) = (25.0, 60.0);

/// Somebody to be turned away.
#[derive(Debug)]
struct Wanted {
    source: Source,
    category: String,
    reason: String,
}

/// What speaks against the clients.
#[derive(Debug)]
pub(super) struct Reprisals {
    evidence: Mutex<Evidence>,
    wanted: Mutex<Vec<Wanted>>,
    /// What the newest incidents have cost so far, by their names.
    paid: Mutex<Vec<(String, f64)>>,
}

impl Default for Reprisals {
    fn default() -> Self {
        Self { evidence: Mutex::new(Evidence::new(WATCHED)), wanted: Mutex::default(), paid: Mutex::default() }
    }
}

impl Reprisals {
    fn want(&self, wanted: Wanted) {
        let mut all = self.wanted.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() < AT_ONCE && !all.iter().any(|one| one.source == wanted.source) {
            all.push(wanted);
        }
    }

    /// What is left to pay of `cost` for an incident.
    fn charge(&self, id: &str, cost: f64) -> f64 {
        let mut paid = self.paid.lock().unwrap_or_else(PoisonError::into_inner);
        let before = paid.iter().position(|(one, _)| one == id).map_or(0.0, |at| paid.remove(at).1);
        if paid.len() >= AT_ONCE {
            paid.remove(0);
        }
        paid.push((id.to_owned(), cost.max(before)));
        (cost - before).max(0.0)
    }

    /// Forgets what somebody did.
    pub(super) fn forget(&self, source: &Source) {
        let mut evidence = self.evidence.lock().unwrap_or_else(PoisonError::into_inner);
        match source {
            Source::Address(ip) => evidence.forget_address(ip),
            Source::Build { .. } => evidence.forget_build(&source.key()),
        }
    }
}

/// Whether a finding that is held against its client is an attack.
pub(super) fn is_attack(finding: &Finding) -> bool {
    evidence::is_attack(&finding.kind, &finding.category, finding.outcome)
}

impl Control {
    fn enough(&self) -> Enough {
        let (attacks, addresses) = self.env.threats.enough;
        Enough { attacks: i64::try_from(attacks.unwrap_or(3)).unwrap_or(i64::MAX), addresses: addresses.unwrap_or(4) }
    }

    /// Whether the gateway may turn `ip` away by itself. An address of an own
    /// network is rarely a client: it is a proxy that does not say for whom it
    /// asks, and would be everybody.
    fn may_be_turned_away(&self, ip: IpAddr) -> bool {
        self.env.threats.acts && self.is_somebody(ip)
    }

    fn is_somebody(&self, ip: IpAddr) -> bool {
        !is_inside(ip) && self.why_never_blocked(ip).is_none()
    }

    /// Has `ip` turned away for a while because the operator wrote that it
    /// shall be, whether or not the gateway does so by itself.
    pub(super) fn turn_away_for(&self, ip: IpAddr, reason: &str) {
        if self.is_somebody(ip) {
            let source = Source::Address(client(ip));
            self.found.reprisals.want(Wanted { source, category: "playbook".into(), reason: reason.to_owned() });
        }
    }

    /// Has `ip` turned away for what it did in many requests. Returns whether
    /// it may be.
    pub(super) fn turn_away_guesser(&self, ip: IpAddr, category: &str, reason: &str) -> bool {
        let may = self.may_be_turned_away(ip);
        if may {
            let source = Source::Address(client(ip));
            self.found.reprisals.want(Wanted { source, category: category.to_owned(), reason: reason.to_owned() });
        }
        may
    }

    /// `count` attacks of a client, the last of them at `at`.
    pub(super) fn attacked(&self, ip: IpAddr, print: &str, category: &str, (count, at): (i64, i64)) {
        if !self.may_be_turned_away(ip) {
            return;
        }
        let build = Source::parse(&format!("{print}|{ip}")).filter(|_| !print.is_empty());
        let Some(build @ Source::Build { class, .. }) = &build else { return };
        let (of_build, of_address) = {
            let mut evidence = self.found.reprisals.evidence.lock().unwrap_or_else(PoisonError::into_inner);
            let of_build = evidence.of_build(&build.key(), client(ip), count, at, self.enough());
            (of_build, evidence.of_address(client(ip), class, at))
        };
        let minutes = evidence::WINDOW / 60_000_000;
        let want = |source, reason| self.found.reprisals.want(Wanted { source, category: category.to_owned(), reason });
        if of_build {
            let attacks = self.enough().attacks;
            want(
                build.clone(),
                format!("{attacks} attacks or more came from this build on this network within {minutes} minutes"),
            );
        }
        if of_address {
            want(Source::Address(client(ip)), format!("{BUILDS} builds attacked from this address within {minutes} minutes"));
        }
    }

    /// What a client did belongs together: it costs them their reputation,
    /// and the worst of it, where the operator wants that, their access.
    pub(super) fn answer(&self, incident: &Incident) {
        let Some(ip) = incident.client.parse().ok().filter(|ip| self.may_be_turned_away(*ip)) else { return };
        let is = |severity: Severity| incident.severity == severity.name();
        if incident.kinds.len() < KINDS.0 || is(Severity::Low) {
            return;
        }
        let cost = self.found.reprisals.charge(&incident.id, if is(Severity::Medium) { COSTS.0 } else { COSTS.1 });
        if cost > 0.0 {
            self.burden(ip, Fault::Incident, cost);
        }
        if self.env.threats.acts_on_incidents && is(Severity::Critical) && incident.kinds.len() >= KINDS.1 {
            let reason = format!("what one client did belongs together: {}", incident.kinds.join(", "));
            self.found.reprisals.want(Wanted { source: Source::Address(client(ip)), category: "incident".into(), reason });
        }
    }

    /// Turns away whom it has to be.
    pub(super) fn turn_away_attackers(&self) {
        let wanted = std::mem::take(&mut *self.found.reprisals.wanted.lock().unwrap_or_else(PoisonError::into_inner));
        if wanted.is_empty() {
            return;
        }
        let mut is_any = false;
        for one in wanted {
            match self.turn_away_by_itself(&one) {
                Ok(Some(seconds)) => {
                    is_any = true;
                    let about: [(&str, &dyn std::fmt::Display); 3] =
                        [("source", &one.source.key()), ("seconds", &seconds), ("why", &one.reason)];
                    self.log(Level::Warn, "somebody who attacks is turned away for a while", &about);
                }
                // Somebody was let back in, or is turned away already.
                Ok(None) => {}
                Err(e) => {
                    // What is known of them stays, and the next attack is
                    // another reason.
                    self.log(Level::Error, "somebody who attacks could not be turned away", &[("error", &e)]);
                    break;
                }
            }
            self.found.reprisals.forget(&one.source);
        }
        if is_any && let Err(e) = self.blocks_changed() {
            self.log(Level::Warn, "the blocks could not be read", &[("error", &e)]);
        }
    }

    fn turn_away_by_itself(&self, one: &Wanted) -> Result<Option<i64>> {
        let began_at = now();
        let (class, terms) = match &one.source {
            Source::Address(_) => (String::new(), ADDRESS),
            Source::Build { class, .. } => (class.clone(), Terms { first: self.build_seconds(), most: self.build_seconds() }),
        };
        let block = Block {
            source: one.source.key(),
            class,
            category: one.category.clone(),
            reason: one.reason.clone(),
            began_at,
            ..Block::default()
        };
        self.blocks()?.put_by_itself(block, terms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_incident_costs_what_it_has_become_and_no_more() {
        let all = Reprisals::default();
        let costs = [("a", 25.0), ("a", 25.0), ("b", 60.0), ("a", 60.0), ("a", 25.0), ("a", 60.0)];
        let paid = costs.map(|(id, cost)| all.charge(id, cost).to_string());
        assert_eq!(paid, ["25", "0", "60", "35", "0", "0"]);
        for n in 0..1_000 {
            all.charge(&n.to_string(), 25.0);
            all.want(Wanted { source: Source::Address([10, 0, 0, 1].into()), category: n.to_string(), reason: String::new() });
        }
        assert_eq!(all.paid.lock().unwrap_or_else(PoisonError::into_inner).len(), AT_ONCE);
        assert_eq!(all.wanted.lock().unwrap_or_else(PoisonError::into_inner).len(), 1, "one is turned away once");
    }
}
