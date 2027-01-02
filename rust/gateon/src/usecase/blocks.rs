// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Turning somebody away by hand, and letting them back in.

use std::net::IpAddr;
use std::time::{Duration, UNIX_EPOCH};

use beerus::{Result, encoding};
use gateon_proto::v1;

use super::accounts::now;
use super::control::Control;
use crate::data::{Block, Blocks, Kind, NEVER};
use crate::domain::source::{Source, class};

/// How long a build of client is blocked: its next release is another one,
/// and the people on a network change.
/// The blocks one page lists when nobody says.
const PAGE: i32 = 50;
/// The longest reason that is kept.
const LONGEST: usize = 1_024;

/// Whom a block cannot be for.
const NOBODY: &str = "is neither an address nor a client build on a network. Everybody with the same software has the same \
                      fingerprint, so a build is blocked on one network at a time: name an address on it after the \
                      fingerprint, as in <fingerprint>|203.0.113.7";

pub(super) fn written(seconds: i64) -> String {
    encoding::rfc3339(UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).unwrap_or(0)))
}

fn short(text: &str, otherwise: &str) -> String {
    let text = text.trim();
    let kept = text.get(..text.floor_char_boundary(LONGEST)).unwrap_or_default().replace('\0', "\u{fffd}");
    if kept.is_empty() { otherwise.into() } else { kept }
}

/// What a request for a list asks for, among the blocks; `None` when it
/// asks for what was found out instead.
fn kind(status: &str) -> Option<Kind> {
    match status {
        "mitigated" => Some(Kind::Any),
        "user_mitigated" | "userMitigated" => Some(Kind::Build),
        "ip_mitigated" | "ipMitigated" => Some(Kind::Address),
        _ => None,
    }
}

impl From<Block> for v1::Anomaly {
    fn from(block: Block) -> Self {
        let is_address = block.class.is_empty();
        let lasting = block.ends_at == NEVER;
        let ends = if lasting { "until somebody lifts it" } else { "until the time shown, or until somebody lifts it" };
        let who = if is_address { "This address is" } else { "Clients of this build on this network are" };
        Self {
            r#type: if is_address { "ip_shunning" } else { "JA4+" }.into(),
            severity: "high".into(),
            mitigated: true,
            action_taken: "blocked".into(),
            recommendation: format!("{who} turned away {ends}."),
            timestamp: written(block.began_at),
            expires_at: if lasting { String::new() } else { written(block.ends_at) },
            description: block.reason,
            category: block.category,
            ja4plus: if is_address { String::new() } else { block.source.clone() },
            ja4: block.class,
            source: block.source,
            ..Self::default()
        }
    }
}

impl Control {
    pub(super) fn blocks(&self) -> Result<Blocks> {
        self.database().map(Blocks::new)
    }

    /// How long a build is turned away.
    pub(super) fn build_seconds(&self) -> i64 {
        i64::try_from(self.env.threats.build.as_secs()).unwrap_or(i64::MAX).max(1)
    }

    /// Whether requests from `ip` are carried whatever the blocks say.
    pub(super) fn why_never_blocked(&self, ip: IpAddr) -> Option<&'static str> {
        if ip.to_canonical().is_loopback() {
            return Some("is this host itself, and everybody behind a proxy on it that does not say who they are");
        }
        let is_named = self.env().never_blocked.iter().any(|network| network.contains(ip));
        is_named.then_some("is in GATEON_MITIGATION_ALLOWLIST, whose addresses are never turned away")
    }

    /// Blocks `named`; `Err` is why not, for a person.
    pub(super) fn turn_away(
        &self,
        named: &str,
        category: &str,
        reason: &str,
        seconds: Option<i64>,
    ) -> Result<Result<String, String>> {
        let named = named.trim();
        let Some(source) = Source::parse(named) else {
            return Ok(Err(format!("{named:?} {NOBODY}.")));
        };
        if let Some(why) = named.parse().ok().and_then(|ip| self.why_never_blocked(ip)) {
            return Ok(Err(format!("{named} was not blocked: it {why}.")));
        }
        let began_at = now();
        let seconds = if matches!(source, Source::Build { .. }) { Some(self.build_seconds()) } else { seconds };
        let mut block = Block {
            source: source.key(),
            class: if let Source::Build { class, .. } = &source { class.clone() } else { String::new() },
            category: short(category, "manual"),
            reason: short(reason, "Blocked by hand"),
            began_at,
            ends_at: seconds.map_or(NEVER, |s| began_at.saturating_add(s)),
            ..Block::default()
        };
        self.blocks()?.put(&mut block)?;
        self.blocks_changed()?;
        let until =
            if block.ends_at == NEVER { "until it is lifted".into() } else { format!("until {}", written(block.ends_at)) };
        Ok(Ok(format!("Blocked {} {until}.", source.reach())))
    }

    /// Blocks an address, or a build of client on a network.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn block(&self, asked: &v1::MitigateThreatRequest) -> Result<v1::MitigateThreatResponse> {
        let seconds = Some(i64::from(asked.duration_seconds)).filter(|s| *s > 0);
        let done = self.turn_away(&asked.source, &asked.category, &asked.reason, seconds)?;
        Ok(v1::MitigateThreatResponse { success: done.is_ok(), message: done.unwrap_or_else(|why| why) })
    }

    /// Lifts a block. A fingerprint without a network, as a finding shows
    /// one, is let back in on that of the address beside it, or else on all
    /// of them.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn lift_block(&self, asked: &v1::RemoveMitigatedThreatRequest) -> Result<v1::RemoveMitigatedThreatResponse> {
        let (source, print) = (asked.source.trim(), asked.ja4plus.trim());
        let is_beside = !print.is_empty() && !print.contains('|') && source.parse::<IpAddr>().is_ok();
        let print = if is_beside { format!("{print}|{source}") } else { print.to_owned() };
        let named = [source, &print];
        let blocks = self.blocks()?;
        let mut is_lifted = false;
        for name in named.into_iter().filter(|name| !name.is_empty()) {
            is_lifted |= match Source::parse(name) {
                // A trap turns people away as well, and nothing else lets
                // them back in before their time.
                Some(source) => {
                    self.found.reprisals.forget(&source);
                    blocks.lift(&source.key(), now())? | name.parse().is_ok_and(|ip| self.forgive(ip))
                }
                None => blocks.lift_class(&class(name), now())?,
            };
        }
        self.blocks_changed()?;
        let who = named.into_iter().find(|name| !name.is_empty()).unwrap_or_default();
        let message = match who {
            "" => "Say whose block to lift.".to_owned(),
            who if is_lifted => format!("The block on {who} is lifted."),
            who => {
                format!("There is no block on {who}, so nothing was lifted. The list of blocks has each under its exact name.")
            }
        };
        Ok(v1::RemoveMitigatedThreatResponse { success: is_lifted, message })
    }

    /// The blocks that are in force, or what was found out about requests.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn findings(&self, asked: &v1::ListSecurityThreatsRequest) -> Result<v1::ListSecurityThreatsResponse> {
        let Some(kind) = kind(&asked.status) else { return self.found(asked) };
        let size = if asked.limit > 0 { asked.limit } else { PAGE };
        let (skip, size) = (u32::try_from(asked.offset).unwrap_or(0), u32::try_from(size).unwrap_or(0));
        let (blocks, total) = self.blocks()?.page(kind, now(), skip, size)?;
        Ok(v1::ListSecurityThreatsResponse {
            threats: blocks.into_iter().map(Into::into).collect(),
            total_count: i32::try_from(total).unwrap_or(i32::MAX),
        })
    }
}
