// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who is turned away by the blocks in the database, without asking it for
//! each request.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use beerus::Result;

use super::accounts::now;
use super::control::Control;
use crate::domain::network::{client, neighbourhood};
use crate::domain::source::{Source, class};

/// How often all of them are read again, whether anything seems to have
/// changed or not: one that was lifted elsewhere in the second in which
/// another was set does not show.
const WHOLE: Duration = Duration::from_secs(60);

/// The blocks as they were last read.
#[derive(Debug, Default)]
pub(super) struct Barred {
    /// What drops their packets before the gateway sees them.
    pub(super) kernel: super::kernel::Kernel,
    /// Whether there are any: most gateways have none, most of the time.
    is_any: AtomicBool,
    held: RwLock<Held>,
    /// Held while they are read, so that an older reading never comes last.
    read: Mutex<Option<Reading>>,
}

/// When each of them ends, in Unix seconds.
#[derive(Debug, Default)]
struct Held {
    addresses: HashMap<IpAddr, i64>,
    builds: HashMap<String, i64>,
}

/// What told one reading from the next.
#[derive(Debug)]
struct Reading {
    at: Instant,
    /// How many there were, and the newest.
    sign: (i64, Option<(String, i64, i64)>),
}

impl Held {
    fn has(&self, ip: IpAddr, print: impl FnOnce() -> Option<String>, now: i64) -> bool {
        let is_in_force = |ends: Option<&i64>| ends.is_some_and(|ends| *ends > now);
        if is_in_force(self.addresses.get(&client(ip))) {
            return true;
        }
        if self.builds.is_empty() {
            return false;
        }
        let Some(print) = print() else { return false };
        let key = format!("{}|{}", class(&print), neighbourhood(ip));
        is_in_force(self.builds.get(&key))
    }
}

impl Control {
    /// Whether requests of this client are turned away by a block. `print`
    /// is the fingerprint of the one at hand.
    pub fn is_barred(&self, ip: IpAddr, print: impl FnOnce() -> Option<String>) -> bool {
        self.barred.is_any.load(Relaxed)
            && self.barred.held.read().unwrap_or_else(PoisonError::into_inner).has(ip, print, now())
            && self.why_never_blocked(ip).is_none()
    }

    /// Reads the blocks when they have changed, here or at another gateway
    /// on the same database. While it cannot be read, those of before stay.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn tend_blocks(&self) -> Result<()> {
        let blocks = self.blocks()?;
        let mut read = self.barred.read.lock().unwrap_or_else(PoisonError::into_inner);
        let (newest, count) = blocks.page(crate::data::Kind::Any, now(), 0, 1)?;
        let sign = (count, newest.into_iter().next().map(|block| (block.source, block.began_at, block.ends_at)));
        if read.as_ref().is_some_and(|read| read.sign == sign && read.at.elapsed() < WHOLE) {
            return Ok(());
        }
        let mut held = Held::default();
        for (source, ends) in blocks.in_force(now())? {
            match Source::parse(&source) {
                Some(Source::Address(ip)) => drop(held.addresses.insert(ip, ends)),
                Some(Source::Build { .. }) => drop(held.builds.insert(source, ends)),
                None => {}
            }
        }
        self.barred.is_any.store(!held.addresses.is_empty() || !held.builds.is_empty(), Relaxed);
        *self.barred.held.write().unwrap_or_else(PoisonError::into_inner) = held;
        *read = Some(Reading { at: Instant::now(), sign });
        Ok(())
    }

    /// Puts a change to them in force at once, in the kernel as well.
    pub(super) fn blocks_changed(&self) -> Result<()> {
        *self.barred.read.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.tend_blocks()?;
        self.block_in_kernel();
        Ok(())
    }

    /// The addresses that are blocked now, each as what one client can hold.
    pub(super) fn barred_addresses(&self) -> BTreeSet<IpAddr> {
        let (held, now) = (self.barred.held.read().unwrap_or_else(PoisonError::into_inner), now());
        held.addresses.iter().filter(|(_, ends)| **ends > now).map(|(ip, _)| client(*ip)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_ends_without_being_read_again() {
        let ip = IpAddr::from([203, 0, 113, 7]);
        let print = || Some("ge11nn0100_494aa2c544e1".to_owned());
        let mut held = Held::default();
        held.addresses.insert(ip, 10);
        assert!(held.has(ip, print, 9) && !held.has(ip, print, 10));
        held.builds.insert("--11--0100_494aa2c544e1|203.0.113.0/24".into(), 20);
        assert!(held.has(ip, print, 19) && !held.has(ip, print, 20) && !held.has(ip, || None, 19));
        assert!(!held.has(IpAddr::from([203, 0, 114, 7]), print, 19));
    }
}
