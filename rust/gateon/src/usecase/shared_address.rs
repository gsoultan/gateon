// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Addresses that several gateways share, of which one holds them.
//!
//! When it is gone, another takes them in a few seconds, and clients never
//! learn that there are two. A gateway that cannot take them says nothing:
//! if it said that it holds them, whoever could would wait for it.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Level, Result};

use super::control::Control;
use crate::data::shared_address::{Ether, announce, hold, release};
use crate::domain::audit;
use crate::domain::election::{Doubt, Election, Terms, Word};
use crate::domain::secret::random;

/// How often the same trouble is told.
const TOLD: Duration = Duration::from_secs(60);
/// How often in a row the network is told where the addresses are. Some of it
/// may still be waking up.
const TIMES: u8 = 5;

/// This gateway's part in it.
#[derive(Debug)]
struct Part {
    terms: Terms,
    password: String,
    ether: Ether,
    election: Election,
    /// How often the network has yet to be told where the addresses are.
    unannounced: u8,
}

/// The addresses this gateway shares with others.
#[derive(Debug, Default)]
pub struct Shared {
    part: Mutex<Option<Part>>,
    /// What trouble was told last, and when.
    told: Mutex<Option<(String, Instant)>>,
}

impl Part {
    fn new(terms: Terms, password: &str) -> Result<Self> {
        let ether = Ether::open(&terms.interface)?;
        // What an earlier run left behind is somebody else's by now.
        for address in &terms.addresses {
            release(&terms.interface, *address)?;
        }
        let election = Election::new(u64::from_be_bytes(random()?), &terms, Instant::now());
        Ok(Self { terms, password: password.to_owned(), ether, election, unannounced: 0 })
    }

    fn hold(&self) -> Result<()> {
        let hold = |address: &_| hold(&self.terms.interface, *address, self.terms.lease());
        self.terms.addresses.iter().try_for_each(hold)
    }

    /// Gives all of them up, as far as that can be done.
    fn release(&self) -> Result<()> {
        let release = |address: &_| release(&self.terms.interface, *address).map(drop);
        self.terms.addresses.iter().map(release).fold(Ok(()), Result::and)
    }

    fn say(&self, is_last: bool) -> Result<()> {
        self.ether.say(&self.election.word(&self.terms, audit::now(), is_last).seal(&self.password))
    }

    fn named(&self) -> String {
        self.terms.addresses.iter().map(|(ip, _)| ip.to_string()).collect::<Vec<_>>().join(", ")
    }
}

impl Control {
    /// Tells of trouble, and the same not again for a while.
    fn sharing_failed(&self, why: &str) {
        let mut told = self.listened.1.told.lock().unwrap_or_else(PoisonError::into_inner);
        if told.as_ref().is_some_and(|(before, at)| before == why && at.elapsed() < TOLD) {
            return;
        }
        *told = Some((why.to_owned(), Instant::now()));
        drop(told);
        self.log(Level::Error, "the shared addresses are not in good hands", &[("err", &why)]);
    }

    /// Does what the election of the shared addresses asks for now.
    pub fn tend_shared_addresses(&self) {
        let config = self.config();
        let ha = config.ha.clone().unwrap_or_default();
        let (interface, priority) = &self.env.start.own_part;
        let terms = match Terms::of(&ha, (interface.as_deref(), *priority)) {
            Ok(terms) => terms,
            Err(e) => return self.sharing_failed(&e.message),
        };
        let mut part = self.listened.1.part.lock().unwrap_or_else(PoisonError::into_inner);
        let is_same = |part: &Part| Some(&part.terms) == terms.as_ref() && part.password == ha.auth_pass && part.ether.is_good();
        if !part.as_ref().is_some_and(is_same) {
            if let Some(before) = part.take() {
                self.leave(&before);
            }
            let Some(terms) = terms else { return };
            match Part::new(terms, &ha.auth_pass) {
                Ok(new) => {
                    let (interface, addresses) = (&new.terms.interface, &new.named());
                    self.log(Level::Info, "the gateway shares addresses", &[("interface", interface), ("addresses", addresses)]);
                    *part = Some(new);
                }
                Err(e) => return self.sharing_failed(&e.message),
            }
        }
        if let Some(part) = part.as_mut() {
            self.hear_others(part);
            self.have_shared(part);
        }
    }

    /// Hears what the others say.
    fn hear_others(&self, part: &mut Part) {
        let (now, clock) = (Instant::now(), audit::now());
        for packet in part.ether.hear() {
            let word = match Word::open(&packet, &part.password, clock) {
                Ok(word) => word,
                Err(Doubt::Stranger) => {
                    self.sharing_failed("somebody who does not know ha.auth_pass speaks for a gateway, and is not believed");
                    continue;
                }
                Err(Doubt::Time) => {
                    self.sharing_failed("the clock of another gateway is more than ten seconds off, and it is not believed");
                    continue;
                }
            };
            if part.election.hear(&word, &part.terms, now) {
                self.log(Level::Info, "another gateway holds the shared addresses now", &[("addresses", &part.named())]);
                if let Err(e) = part.release() {
                    self.sharing_failed(&e.message);
                }
            }
        }
    }

    /// Takes the addresses when it is time, keeps them, and says so.
    fn have_shared(&self, part: &mut Part) {
        let now = Instant::now();
        if part.election.is_due(now) {
            let taken = part.hold();
            part.election.took(taken.is_ok(), &part.terms, now);
            match taken {
                Ok(()) => {
                    part.unannounced = TIMES;
                    self.log(Level::Info, "this gateway holds the shared addresses now", &[("addresses", &part.named())]);
                }
                Err(e) => {
                    let _ = part.release();
                    self.sharing_failed(&e.message);
                }
            }
        }
        if !part.election.must_speak(&part.terms, now) {
            return;
        }
        // Whoever cannot keep them makes room for somebody who can.
        if let Err(e) = part.hold() {
            part.election.took(false, &part.terms, now);
            let _ = part.release().and(part.say(true));
            return self.sharing_failed(&e.message);
        }
        if let Err(e) = part.say(false) {
            self.sharing_failed(&e.message);
        }
        if part.unannounced > 0 {
            part.unannounced -= 1;
            if let Err(e) = announce(&part.terms.interface, &part.terms.addresses) {
                self.sharing_failed(&e.message);
            }
        }
    }

    /// Gives up what this gateway holds, and says so.
    fn leave(&self, part: &Part) {
        if !part.election.is_holder() {
            return;
        }
        // First they are gone here, and then somebody else may take them.
        match part.release().and_then(|()| part.say(true)) {
            Ok(()) => self.log(Level::Info, "this gateway has given the shared addresses up", &[("addresses", &part.named())]),
            Err(e) => self.sharing_failed(&e.message),
        }
    }

    /// The gateway ends, and nobody has to wait for it.
    pub fn leave_shared_addresses(&self) {
        let part = self.listened.1.part.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(part) = part {
            self.leave(&part);
        }
    }
}
