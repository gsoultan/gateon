// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Has the kernel drop what the gateway would turn away, before the system
//! spends anything on it.
//!
//! Every few seconds what the filter in the kernel does is compared with what
//! the settings and the blocks ask for, and what is different is changed. So a
//! filter that could not be attached is tried again, and one whose network card
//! went away comes back with it. The gateway turns everybody away all the same
//! that the filter should have dropped: it is never what the safety of a host
//! hangs on.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use gateon_proto::v1;

use super::antivirus::Told;
use super::control::Control;
use crate::config::Management;
use crate::data::host::default_interface;
use crate::data::kernel::{Filter, Place, Rules, prefixes};
use crate::domain::entrypoint;
use crate::domain::kernel::{Order, REASONS, order};
use crate::domain::network::cloudflare;

/// How long until it is tried again what the kernel refused.
const AGAIN: Duration = Duration::from_secs(60);
/// The interface where nothing says which: what a container calls its own.
const USUAL: &str = "eth0";

/// The filter, if there is one.
#[derive(Debug, Default)]
pub(super) struct Kernel(Mutex<Held>);

#[derive(Debug, Default)]
struct Held {
    filter: Option<Filter>,
    /// What it was asked for when it was last attached, or tried to be.
    asked: Option<Order>,
    tried: Option<Instant>,
    /// Why it is not attached, or not where it should be.
    why: Option<String>,
    /// Why it does not do all that it is asked for.
    trouble: Option<String>,
    /// How many blocked addresses it had no room for.
    left: usize,
    /// Who sent the most packets, when that was last looked up.
    busiest: Option<(Instant, Vec<(IpAddr, u64)>)>,
}

/// How the filter is doing.
#[derive(Clone, Debug, Default)]
pub struct Filtering {
    /// Whether the settings ask for it.
    pub is_wanted: bool,
    /// Where it is attached.
    pub place: Option<Place>,
    /// Why it is not, or not where it should be.
    pub why: Option<String>,
    /// How many addresses it blocks.
    pub blocked: usize,
    /// Whether the management port opens to those who knock.
    pub is_knocking: bool,
    /// The packets it dropped, and why.
    pub drops: Vec<(&'static str, u64)>,
}

fn told(is_bad: bool, what: String) -> Told {
    Told { is_bad, what }
}

impl Held {
    /// Whether what is attached is no longer what is asked for. Some of it
    /// is changed without attaching it anew, which some cards take a second for.
    fn is_elsewhere(&self, wanted: &Order, interface: &str) -> bool {
        let of = |order: &Order| (order.is_early, order.is_generic_allowed);
        let place = self.filter.as_ref().and_then(Filter::place);
        self.asked.as_ref().map(of) != Some(of(wanted)) || place.is_none_or(|p| p.interface != interface || !p.is_there())
    }

    /// Attaches a filter that has been told what to do.
    fn attach(&mut self, wanted: &Order, interface: &str, rules: &Rules, blocked: &BTreeSet<IpAddr>) -> Vec<Told> {
        // The one before goes first: a card runs one.
        self.filter = None;
        (self.asked, self.tried) = (Some(wanted.clone()), Some(Instant::now()));
        (self.trouble, self.busiest) = (None, None);
        let before = self.why.take();
        let attach = || {
            let mut filter = Filter::load()?;
            filter.tell(rules)?;
            let left = filter.block(blocked)?;
            let why = filter.attach(interface, wanted.is_early, wanted.is_generic_allowed)?;
            Ok::<_, beerus::Error>((filter, left, why))
        };
        match attach() {
            Ok((filter, left, why)) => {
                let mode = filter.place().map_or("", |place| place.mode);
                let mut all = vec![told(false, format!("the filter in the kernel is attached to {interface} ({mode})"))];
                all.extend(why.iter().map(|why| told(false, format!("the filter is not in the network driver: {why}"))));
                all.extend(wanted.gaps.iter().map(|gap| told(true, format!("the filter in the kernel: {gap}"))));
                (self.filter, self.left, self.why) = (Some(filter), left, why);
                all
            }
            Err(e) => {
                let why = e.to_string();
                // It is said once, and not every time that it is tried.
                let is_new = before.as_ref() != Some(&why);
                let all = is_new.then(|| told(true, format!("the filter in the kernel is not attached: {why}")));
                self.why = Some(why);
                all.into_iter().collect()
            }
        }
    }

    /// Changes what the one that is attached does.
    fn change(&mut self, wanted: &Order, rules: &Rules, blocked: &BTreeSet<IpAddr>) -> Vec<Told> {
        let Some(filter) = &mut self.filter else { return Vec::new() };
        let mut all = Vec::new();
        let left = match filter.tell(rules).and_then(|()| filter.block(blocked)) {
            Ok(left) => {
                self.trouble = None;
                left
            }
            Err(e) => {
                let trouble = format!("the filter in the kernel does not do all that it is asked for: {e}");
                if self.trouble.as_ref() != Some(&trouble) {
                    all.push(told(true, trouble.clone()));
                }
                self.trouble = Some(trouble);
                self.left
            }
        };
        if left > 0 && self.left == 0 {
            all.push(told(true, format!("the filter in the kernel has no room for {left} of the blocked addresses; the gateway turns those away itself")));
        }
        self.left = left;
        let known = self.asked.as_ref().map(|asked| asked.gaps.clone()).unwrap_or_default();
        let new = wanted.gaps.iter().filter(|gap| !known.contains(gap));
        all.extend(new.map(|gap| told(true, format!("the filter in the kernel: {gap}"))));
        self.asked = Some(wanted.clone());
        all
    }
}

impl Control {
    /// The ports that the gateway listens at.
    fn listened(&self, management: u16) -> BTreeSet<u16> {
        let doors = self.objects.all::<v1::EntryPoint>();
        let ports = doors.values().filter_map(|door| entrypoint::place(&door.address).ok()).map(|(_, port)| port);
        ports.chain([management]).filter(|port| *port != 0).collect()
    }

    /// Who is never dropped, but for the port of the dashboard: whom the
    /// operator named, and the proxies, behind which everybody is.
    fn spared(&self) -> BTreeSet<(IpAddr, u8)> {
        let env = self.env();
        let cloudflare = if self.trusts_cloudflare() { cloudflare() } else { &[] };
        prefixes(env.never_blocked.iter().chain(&env.trusted_proxies).chain(cloudflare))
    }

    /// What the settings ask for now, and what the filter is told for it.
    pub(super) fn kernel_order(&self) -> Option<(Order, Rules)> {
        let config = self.config();
        let ebpf = config.ebpf.as_ref().filter(|ebpf| ebpf.enabled)?;
        let management = Management::of(self.env(), config.management.as_ref()).map_or(0, |of| of.addr.port());
        let served = self.listened(management);
        let order = order(ebpf, management, |port| served.contains(&port))?;
        let rules = Rules {
            packets: if order.is_limiting { self.env().traffic.packets } else { 0 },
            port: order.gate.port,
            knock: order.gate.knock.clone(),
            listed: prefixes(&order.gate.listed),
            spared: self.spared(),
            served,
        };
        Some((order, rules))
    }

    /// Has the filter in the kernel do what the settings and the blocks ask
    /// for. Answers with what is worth a line in the log.
    pub fn tend_kernel(&self) -> Vec<Told> {
        let wanted = self.kernel_order();
        let mut held = self.barred.kernel.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((wanted, rules)) = wanted else {
            let was_there = held.filter.is_some();
            *held = Held::default();
            return was_there.then(|| told(false, "the filter in the kernel is gone".into())).into_iter().collect();
        };
        let blocked = if wanted.is_blocking { self.barred_addresses() } else { BTreeSet::new() };
        let current = held.filter.as_ref().and_then(Filter::place).map(|place| place.interface.clone());
        // While no route says where the traffic is, it stays where it was.
        let interface = wanted.interface.clone().or_else(default_interface).or(current).unwrap_or_else(|| USUAL.into());
        if !held.is_elsewhere(&wanted, &interface) {
            return held.change(&wanted, &rules, &blocked);
        }
        let is_same = held.asked.as_ref() == Some(&wanted) && held.filter.is_none();
        if is_same && held.tried.is_some_and(|tried| tried.elapsed() < AGAIN) {
            return Vec::new();
        }
        held.attach(&wanted, &interface, &rules, &blocked)
    }

    /// Has the filter that is attached know of the blocks at once. What it does
    /// not take it is told again in a few seconds.
    pub(super) fn block_in_kernel(&self) {
        let mut held = self.barred.kernel.0.lock().unwrap_or_else(PoisonError::into_inner);
        if held.asked.as_ref().is_some_and(|asked| asked.is_blocking)
            && let Some(filter) = &mut held.filter
        {
            let _ = filter.block(&self.barred_addresses());
        }
    }

    /// Takes the filter out of the kernel. With an old kernel it would stay when
    /// the gateway ends.
    pub fn release_kernel(&self) {
        *self.barred.kernel.0.lock().unwrap_or_else(PoisonError::into_inner) = Held::default();
    }

    /// How the filter in the kernel is doing.
    pub fn filtering(&self) -> Filtering {
        let is_wanted = self.config().ebpf.as_ref().is_some_and(|ebpf| ebpf.enabled);
        let held = self.barred.kernel.0.lock().unwrap_or_else(PoisonError::into_inner);
        let filter = held.filter.as_ref();
        Filtering {
            is_wanted,
            place: filter.and_then(Filter::place).cloned(),
            why: held.trouble.as_ref().or(held.why.as_ref()).cloned(),
            blocked: filter.map_or(0, Filter::blocked),
            is_knocking: filter.is_some() && held.asked.as_ref().is_some_and(|asked| !asked.gate.knock.is_empty()),
            drops: filter.map(|filter| REASONS.into_iter().zip(filter.drops()).collect()).unwrap_or_default(),
        }
    }

    /// Who sent the most packets, as the filter counts them. The table is long,
    /// and every open dashboard asks, so it is read every few seconds.
    pub fn busiest(&self) -> Vec<(IpAddr, u64)> {
        let mut held = self.barred.kernel.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, known)) = &held.busiest
            && at.elapsed() < Duration::from_secs(5)
        {
            return known.clone();
        }
        let found = held.filter.as_ref().map(|filter| filter.busiest(5)).unwrap_or_default();
        held.busiest = Some((Instant::now(), found.clone()));
        found
    }
}
