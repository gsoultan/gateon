// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Blocking the addresses a Wardeon hub asks for, where the settings let it.
//!
//! The gateway asks, and the hub keeps the question until it wants
//! something: nobody has to reach the gateway for it. What stands is in the
//! list of blocks and nowhere else, so what somebody lifts here is over.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Ctx, Level, Result};
use gateon_proto::wardeon::{ActionKind, ActionOutcome, HostAction, StandingAction, TakeActionsRequest, TakeActionsResponse};
use kinetio::future::{Either, select};
use kinetio::time::sleep;

use super::accounts::now;
use super::blocks::written;
use super::control::Control;
use super::hub_needs::{Needs, is_within_reach};
use super::trail::Note;
use super::wardeon::{Course, Outbox, PAUSE};
use crate::data::hub::Line;
use crate::data::{Block, NEVER};
use crate::domain::audit;
use crate::domain::hub::{Hub, MOST_BLOCKS, Trouble, asked};
use crate::domain::source::Source;

/// How long until it is asked again where asking changes nothing.
const LASTING: Duration = Duration::from_secs(60);
/// The least between two questions, and how often it is looked whether one
/// is still to be waited for.
const BRIEFLY: Duration = Duration::from_secs(1);
/// A question that is kept so long was heard: a hub that is away is found out
/// sooner, and one that is there says nothing for minutes.
const HEARD: Duration = Duration::from_secs(12);
/// How much of one answer is done. The hub says the rest again.
const MOST_AT_ONCE: usize = 64;
/// What the blocks are listed under.
const CATEGORY: &str = "wardeon";

/// What is between the gateway and its hub.
#[derive(Debug, Default)]
pub(super) struct Hubs {
    /// What it is to be told.
    pub(super) outbox: Outbox,
    taken: Mutex<Taking>,
}

/// How the hub's blocks are done, for the dashboard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Taking {
    /// Whether it is asked.
    pub is_on: bool,
    /// How many addresses it has blocked here.
    pub standing: usize,
    /// How many it had blocked since the start.
    pub blocked: u64,
    /// How many were not.
    pub refused: u64,
    /// How it goes.
    pub course: Course,
}

/// The way from the hub, which one job has.
#[derive(Debug)]
pub struct HubInlet {
    line: Option<Line>,
    again: Option<Instant>,
    pause: Duration,
    /// What came of what it wanted, which it may not have heard.
    outcomes: Vec<ActionOutcome>,
}

impl Default for HubInlet {
    fn default() -> Self {
        Self { line: None, again: None, pause: PAUSE.0, outcomes: Vec::new() }
    }
}

/// What the hub is told of the blocks that stand.
fn told(standing: &[Block], outcomes: &[ActionOutcome]) -> TakeActionsRequest {
    let left = |block: &Block| StandingAction {
        id: block.asked_as.parse().unwrap_or_default(),
        seconds: u64::try_from(block.ends_at.saturating_sub(now())).unwrap_or(0),
    };
    TakeActionsRequest {
        sender: String::new(),
        able: vec![ActionKind::BlockAddress],
        standing: standing.iter().map(left).collect(),
        outcomes: outcomes.to_vec(),
    }
}

impl Control {
    fn taking(&self) -> MutexGuard<'_, Taking> {
        self.found.hubs.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The hub that may have addresses blocked, if one may.
    fn blocking_hub(&self) -> Option<Hub> {
        self.hub().filter(|hub| hub.may_block)
    }

    /// How the hub's blocks are done.
    pub fn hub_taking(&self) -> Taking {
        Taking { is_on: self.blocking_hub().is_some(), ..*self.taking() }
    }

    /// Asks the hub once what it wants blocked, and does it. It comes back
    /// when the hub answers, when one of its blocks is over, when the
    /// settings change, and when `ctx` ends.
    pub async fn take_from_hub(self: &Arc<Self>, inlet: &mut HubInlet, ctx: &Ctx) {
        let Some(hub) = self.blocking_hub() else {
            *inlet = HubInlet::default();
            return;
        };
        if inlet.line.as_ref().is_some_and(|line| *line.hub() != hub) {
            *inlet = HubInlet::default();
        }
        if inlet.again.is_some_and(|again| Instant::now() < again) {
            return;
        }
        let begun = Instant::now();
        let pause = match self.ask_hub(&hub, inlet, ctx).await {
            Ok(Some((answer, standing))) => {
                inlet.pause = PAUSE.0;
                inlet.outcomes = self.obey(hub, answer, standing).await;
                BRIEFLY
            }
            Ok(None) => BRIEFLY,
            Err(trouble) => {
                self.note_trouble(trouble);
                // What is in between may give up on a question that waits:
                // the hub is not away for that.
                let pause = if begun.elapsed() >= PAUSE.1 { PAUSE.0 } else { inlet.pause };
                inlet.pause = (pause * 2).min(PAUSE.1);
                if trouble.is_lasting() { LASTING } else { pause }
            }
        };
        inlet.again = Some(Instant::now() + pause);
    }

    fn note_trouble(&self, trouble: Trouble) {
        let why = trouble.of_asking();
        if self.taking().course.went_wrong(why) {
            self.log(Level::Warn, "the Wardeon hub cannot block addresses here", &[("why", &why)]);
        }
    }

    fn no_list(&self, e: &beerus::Error) -> Trouble {
        self.log(Level::Error, "the blocks of the Wardeon hub cannot be read or written", &[("err", e)]);
        Trouble::NoList
    }

    /// What the hub wants, with what stood when it was asked; nothing when
    /// it is to be asked anew.
    async fn ask_hub(
        self: &Arc<Self>,
        hub: &Hub,
        inlet: &mut HubInlet,
        ctx: &Ctx,
    ) -> Result<Option<(TakeActionsResponse, Vec<Block>)>, Trouble> {
        let sender = hub.sender.clone();
        let standing = self.run(move |c| c.blocks()?.asked_by(&sender, now(), MOST_BLOCKS)).await;
        let standing = standing.map_err(|e| self.no_list(&e))?;
        self.taking().standing = standing.len();
        let question = told(&standing, &inlet.outcomes);
        let asking = async {
            let line = match inlet.line.take() {
                Some(line) => line,
                None => Line::to(hub.clone()).await.map_err(|_| Trouble::Away)?,
            };
            inlet.line.insert(line).ask(question).await
        };
        let first = standing.iter().map(|block| block.ends_at).min();
        match select(asking, self.wait_with_hub(hub, first, ctx)).await {
            Either::Left(answer) => {
                let answer = answer?;
                self.taking().course.well_at = Some(audit::now());
                Ok(Some((answer, standing)))
            }
            Either::Right(()) => Ok(None),
        }
    }

    /// Waits until the hub has to be asked anew: `first` is when the first
    /// of its blocks is over.
    async fn wait_with_hub(&self, hub: &Hub, first: Option<i64>, ctx: &Ctx) {
        let (begun, mut is_heard) = (Instant::now(), false);
        loop {
            if let Either::Right(()) = select(sleep(BRIEFLY), ctx.done()).await {
                return;
            }
            if !is_heard && begun.elapsed() >= HEARD {
                is_heard = true;
                self.taking().course.well_at = Some(audit::now());
            }
            if first.is_some_and(|ends| ends < now()) || self.blocking_hub().as_ref() != Some(hub) {
                return;
            }
        }
    }

    /// Does what the hub wants, and says what came of it.
    async fn obey(self: &Arc<Self>, hub: Hub, wanted: TakeActionsResponse, standing: Vec<Block>) -> Vec<ActionOutcome> {
        let mut stand = standing.len();
        for id in wanted.end.iter().take(MOST_AT_ONCE) {
            for block in standing.iter().filter(|block| block.asked_as == id.to_string()) {
                let block = block.clone();
                match self.run(move |c| c.lift_for_hub(&block)).await {
                    Ok(is_lifted) => stand -= usize::from(is_lifted),
                    Err(e) => self.note_trouble(self.no_list(&e)),
                }
            }
        }
        let has = |id: u64| standing.iter().any(|block| block.asked_as == id.to_string());
        let begin: Vec<_> = wanted.begin.into_iter().take(MOST_AT_ONCE).collect();
        let needs = if begin.iter().all(|action| has(action.id)) { Ok(Needs::default()) } else { self.needs(hub.clone()).await };
        let mut outcomes = Vec::with_capacity(begin.len());
        for action in begin {
            let id = action.id;
            let problem = match &needs {
                // It was done, and the hub had not heard of it.
                _ if has(id) => None,
                _ if stand >= MOST_BLOCKS => {
                    Some(format!("this gateway already blocks {MOST_BLOCKS} addresses for the hub, and no more at a time"))
                }
                Err(_) => Some("the gateway could not find out whom it depends on".to_owned()),
                Ok(needs) => {
                    let (needs, sender) = (needs.clone(), hub.sender.clone());
                    let done = self.run(move |c| Ok(c.block_for_hub(&sender, &action, &needs).err())).await;
                    let problem = done.unwrap_or_else(|e| Some(e.message));
                    stand += usize::from(problem.is_none());
                    self.taking().blocked += u64::from(problem.is_none());
                    problem
                }
            };
            self.taking().refused += u64::from(problem.is_some());
            outcomes.push(ActionOutcome { id, problem: problem.unwrap_or_default() });
        }
        outcomes
    }

    /// Why an address is not blocked because a hub asks for it. Somebody in
    /// front of the gateway is everybody behind them.
    fn why_not_for_hub(&self, ip: IpAddr, needs: &Needs) -> Option<String> {
        let env = self.env();
        let is_near = |networks: &[_]| networks.iter().any(|network| is_within_reach(ip, network));
        if self.why_never_blocked(ip).is_some() || is_near(&env.never_blocked) {
            return Some("this gateway never blocks that address: it is its own or on GATEON_MITIGATION_ALLOWLIST".into());
        }
        if is_near(&env.trusted_proxies) {
            let why = "it is the address of a proxy in front of this gateway, and everybody behind that would be blocked";
            return Some(why.into());
        }
        needs.why_not(ip).map(str::to_owned)
    }

    /// Does one action; or says why not, for whoever asked for it.
    fn block_for_hub(&self, sender: &str, action: &HostAction, needs: &Needs) -> Result<(), String> {
        let (ip, time) = asked(action).map_err(|e| e.message)?;
        if let Some(why) = self.why_not_for_hub(ip, needs) {
            return Err(why);
        }
        let (began_at, id) = (now(), action.id);
        let mut block = Block {
            source: Source::Address(crate::domain::network::client(ip)).key(),
            category: CATEGORY.into(),
            reason: format!("Asked for by the Wardeon hub, action {id}"),
            began_at,
            ends_at: began_at.saturating_add(i64::try_from(time.as_secs()).unwrap_or(0)),
            asked_by: sender.into(),
            asked_as: id.to_string(),
            ..Block::default()
        };
        let failed = |e: beerus::Error| {
            self.note_trouble(self.no_list(&e));
            "the gateway could not write it to its block list; its log says why".to_owned()
        };
        match self.blocks().and_then(|blocks| blocks.put_unless_longer(&mut block)).map_err(failed)? {
            Some(longer) if longer.asked_by == block.asked_by && longer.asked_as == block.asked_as => return Ok(()),
            Some(longer) if longer.ends_at == NEVER => return Err("it is blocked here already, until somebody lifts it".into()),
            Some(longer) => return Err(format!("it is blocked here already, until {}", written(longer.ends_at))),
            None => {}
        }
        // In the list it is in force within a minute, whatever this says.
        if let Err(e) = self.blocks_changed() {
            self.log(Level::Warn, "a block is not in force yet", &[("err", &e)]);
        }
        let about: [(&str, &dyn std::fmt::Display); 3] = [("ip", &ip), ("action", &id), ("seconds", &time.as_secs())];
        self.log(Level::Warn, "an address is blocked for the Wardeon hub", &about);
        let details = format!("Blocked for {} seconds: the Wardeon hub asked for it in its action {id}", time.as_secs());
        self.note(Note { who: "system".into(), ip, action: "wardeon_block", resource: "mitigation", details });
        Ok(())
    }

    /// Ends a block because the hub asks for it, and nothing that has taken
    /// its place; says whether it was still there.
    fn lift_for_hub(&self, block: &Block) -> Result<bool> {
        let is_lifted = self.blocks()?.lift_as_asked(block, now())?;
        if is_lifted {
            self.blocks_changed()?;
            self.log(Level::Info, "a block is lifted for the Wardeon hub", &[("ip", &block.source), ("action", &block.asked_as)]);
            let details = format!("Unblocked {}: the Wardeon hub ended its action {}", block.source, block.asked_as);
            let ip = block.source.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            self.note(Note { who: "system".into(), ip, action: "wardeon_unblock", resource: "mitigation", details });
        }
        Ok(is_lifted)
    }
}
