// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The filter inside the kernel: putting it there, and the tables through which
//! it is told what to do. The filter itself is `rust/gateon-kernel`.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::path::Path;

use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, HashMap, MapData, PerCpuArray};
use aya::programs::tc::{NlOptions, TcAttach, TcHandle, qdisc_add_clsact, qdisc_detach_program};
use aya::programs::xdp::XdpMode;
use aya::programs::{LinkOrder, NetworkInterface, ProgramError, SchedClassifier, TcAttachType, Xdp};
use aya::{Ebpf, Pod};
use beerus::{Code, Error, Result};

use crate::domain::kernel::{Card, NETWORKS, REASONS, STEPS, missing_rights};
use crate::domain::network::Network;

/// The program as it was compiled, or nothing when this gateway was built
/// without it.
static PROGRAM: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/kernel"));

/// The names the two programs have in it.
const WIRE: &str = "gateon_wire";
const INGRESS: &str = "gateon_ingress";

/// What the kernel and its tables said, for the operator.
fn refused(what: impl std::fmt::Display) -> Error {
    Error::new(Code::UNAVAILABLE, what.to_string())
}

/// What the system itself said, without what was asked of it.
fn cause(error: &(dyn std::error::Error + 'static)) -> String {
    let mut at = error;
    while let Some(under) = at.source() {
        at = under;
    }
    at.to_string()
}

/// Where the filter is attached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// The interface.
    pub interface: String,
    /// What the kernel knows it by; another card may get the same name.
    pub index: u32,
    /// How, as the dashboard knows it: `native`, `generic`, `tcx` or `clsact`.
    pub mode: &'static str,
}

impl Place {
    /// Whether the interface is still the one it was.
    pub fn is_there(&self) -> bool {
        index(&self.interface).is_ok_and(|index| index == self.index)
    }
}

/// What the kernel knows an interface by.
fn index(interface: &str) -> Result<u32> {
    let index = std::fs::read_to_string(Path::new("/sys/class/net").join(interface).join("ifindex"));
    let index = index.ok().and_then(|text| text.trim().parse().ok());
    index.ok_or_else(|| refused(format!("there is no network interface {interface:?}")))
}

/// What there is to know of a network card when it does not do as asked.
fn card(interface: &str) -> Card {
    let at = Path::new("/sys/class/net").join(interface);
    let queues = std::fs::read_dir(at.join("queues")).into_iter().flatten().flatten();
    Card {
        name: interface.to_owned(),
        driver: std::fs::read_link(at.join("device/driver"))
            .ok()
            .and_then(|path| Some(path.file_name()?.to_string_lossy().into_owned()))
            .unwrap_or_default(),
        mtu: std::fs::read_to_string(at.join("mtu")).ok().and_then(|text| text.trim().parse().ok()).unwrap_or(0),
        queues: queues.filter(|queue| queue.file_name().to_string_lossy().starts_with("rx-")).count(),
        processors: std::thread::available_parallelism().map_or(0, std::num::NonZero::get),
        page: nix::unistd::sysconf(nix::unistd::SysconfVar::PAGE_SIZE)
            .ok()
            .flatten()
            .and_then(|bytes| usize::try_from(bytes).ok())
            .unwrap_or(0),
    }
}

/// What everybody is held to, and who may come to the dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    /// The packets a sender may send in a second, or 0 for any number.
    pub packets: u32,
    /// The port of the dashboard, or 0 when it is open to all.
    pub port: u16,
    /// The ports to knock at, in turn.
    pub knock: Vec<u16>,
    /// Who may come without knocking.
    pub listed: BTreeSet<(IpAddr, u8)>,
    /// Who is never blocked nor limited.
    pub spared: BTreeSet<(IpAddr, u8)>,
    /// Where the gateway listens.
    pub served: BTreeSet<u16>,
}

const SECOND: u64 = 1_000_000_000;
/// How long a knock opens the port to who does not use it. The address may be
/// somebody else's by then.
const UNUSED: u64 = 3_600 * SECOND;

/// The bytes of what the filter is told first, as it has them.
fn settings(rules: &Rules, unused: u64) -> [u8; 32] {
    let every = SECOND.checked_div(rules.packets.into()).unwrap_or(0);
    // TCP sends in bursts: a tenth of a second's worth may come at once.
    let burst = (rules.packets / 10).max(64);
    let mut out = [0; 32];
    let words = [burst, rules.port.into(), (!rules.knock.is_empty()).into(), (!rules.listed.is_empty()).into()];
    let bytes = [every, unused].into_iter().flat_map(u64::to_ne_bytes).chain(words.into_iter().flat_map(u32::to_ne_bytes));
    out.iter_mut().zip(bytes).for_each(|(to, from)| *to = from);
    out
}

/// The filter, in the kernel for as long as this is kept.
#[derive(Debug)]
pub struct Filter {
    program: Ebpf,
    place: Option<Place>,
    /// What is in its tables.
    rules: Rules,
    blocked: BTreeSet<IpAddr>,
}

impl Filter {
    /// Gives it to the kernel, where it does nothing yet.
    ///
    /// # Errors
    /// When the kernel does not take it, and why.
    pub fn load() -> Result<Self> {
        if PROGRAM.is_empty() {
            return Err(refused("this gateway was built without the program for the kernel (make rust-kernel)"));
        }
        let missing = missing_rights(&std::fs::read_to_string("/proc/self/status").unwrap_or_default());
        if !missing.is_empty() {
            return Err(refused(format!("the gateway has to have {} for that, and does not", missing.join(" and "))));
        }
        let program = Ebpf::load(PROGRAM).map_err(|e| refused(format!("the kernel does not take the program: {e}")))?;
        Ok(Self { program, place: None, rules: Rules::default(), blocked: BTreeSet::new() })
    }

    /// Where it is attached.
    pub fn place(&self) -> Option<&Place> {
        self.place.as_ref()
    }

    /// Attaches it to an interface: in the driver if `is_early`, and where
    /// that cannot be, behind it. Answers with why it is not in the driver, when it
    /// should be. What it is told before is in force from the first packet.
    ///
    /// # Errors
    /// When it can be attached nowhere, and why.
    pub fn attach(&mut self, interface: &str, is_early: bool, is_generic_allowed: bool) -> Result<Option<String>> {
        let index = index(interface)?;
        let mut why = None;
        let mut mode = None;
        if is_early {
            match self.attach_early(index, is_generic_allowed) {
                Ok((found, None)) => mode = Some(found),
                Ok((found, Some(said))) => (mode, why) = (Some(found), Some(card(interface).refusal(&said))),
                Err(said) => why = Some(card(interface).refusal(&said)),
            }
        }
        let mode = match mode {
            Some(mode) => mode,
            None => self.attach_late(index).map_err(|e| match &why {
                Some(why) => refused(format!("{why} Nor can it be attached behind the driver: {}", cause(&e))),
                None => refused(format!("the kernel does not attach it to {interface}: {}", cause(&e))),
            })?,
        };
        self.place = Some(Place { interface: interface.to_owned(), index, mode });
        Ok(why)
    }

    /// In the driver, or, if allowed, where the kernel does as if it was. That
    /// costs every packet something, so nobody gets it unasked.
    fn attach_early(
        &mut self,
        index: u32,
        is_generic_allowed: bool,
    ) -> std::result::Result<(&'static str, Option<String>), String> {
        let program: &mut Xdp = self
            .program
            .program_mut(WIRE)
            .ok_or_else(|| format!("there is no {WIRE}"))?
            .try_into()
            .map_err(|e: ProgramError| e.to_string())?;
        program.load().map_err(|e| cause(&e))?;
        let Err(e) = program.attach(at(index), XdpMode::Driver) else { return Ok(("native", None)) };
        let said = cause(&e);
        if is_generic_allowed && program.attach(at(index), XdpMode::Skb).is_ok() {
            return Ok(("generic", Some(said)));
        }
        Err(said)
    }

    /// Where the kernel takes a packet over from the driver.
    fn attach_late(&mut self, index: u32) -> std::result::Result<&'static str, ProgramError> {
        let program: &mut SchedClassifier = self
            .program
            .program_mut(INGRESS)
            .ok_or_else(|| ProgramError::IOError(io::Error::other(format!("there is no {INGRESS}"))))?
            .try_into()?;
        program.load()?;
        let order = TcAttach::Tcx { attach_type: TcAttachType::Ingress, order: LinkOrder::first() };
        if program.attach(at(index), order).is_ok() {
            return Ok("tcx");
        }
        // Linux before 6.6. It is there already where somebody else uses it.
        let _ = qdisc_add_clsact(at(index));
        // One that a gateway left that was killed: this way, they stay.
        let _ = qdisc_detach_program(at(index), TcHandle::from(TcAttachType::Ingress), INGRESS);
        let order = TcAttach::Netlink { parent: TcAttachType::Ingress.into(), options: NlOptions::default() };
        program.attach(at(index), order)?;
        Ok("clsact")
    }

    fn hash<K: Pod>(&mut self, name: &'static str) -> Result<HashMap<&mut MapData, K, u8>> {
        self.program.map_mut(name).ok_or_else(|| refused(format!("there is no table {name}")))?.try_into().map_err(refused)
    }

    fn array<V: Pod>(&mut self, name: &'static str) -> Result<Array<&mut MapData, V>> {
        self.program.map_mut(name).ok_or_else(|| refused(format!("there is no table {name}")))?.try_into().map_err(refused)
    }

    fn networks<K: Pod>(&mut self, name: &'static str) -> Result<LpmTrie<&mut MapData, K, u8>> {
        self.program.map_mut(name).ok_or_else(|| refused(format!("there is no table {name}")))?.try_into().map_err(refused)
    }

    /// Takes networks out of a table and puts others in. `held` is what is in
    /// it, and stays true when it ends halfway.
    fn change(
        &mut self,
        tables: [&'static str; 2],
        held: &mut BTreeSet<(IpAddr, u8)>,
        new: &BTreeSet<(IpAddr, u8)>,
    ) -> Result<()> {
        let [v4, v6] = tables;
        let gone: Vec<_> = held.difference(new).map(|one| (*one, false)).collect();
        let more: Vec<_> = new.difference(held).map(|one| (*one, true)).collect();
        for (one, is_new) in gone.into_iter().chain(more) {
            let (ip, bits) = one;
            match ip {
                IpAddr::V4(ip) => put(&mut self.networks(v4)?, &Key::new(bits.into(), ip.octets()), is_new)?,
                IpAddr::V6(ip) => put(&mut self.networks(v6)?, &Key::new(bits.into(), ip.octets()), is_new)?,
            }
            if is_new {
                held.insert(one)
            } else {
                held.remove(&one)
            };
        }
        Ok(())
    }

    /// Tells it what to do. Who may come in is told before the port is shut.
    ///
    /// # Errors
    /// When a table cannot be written; then it is to be told again.
    pub fn tell(&mut self, rules: &Rules) -> Result<()> {
        if self.rules == *rules {
            return Ok(());
        }
        let full = |which: &'static str| {
            move |e: Error| {
                refused(format!("the kernel does not take all of the {which} (it has room for {NETWORKS} of each family): {e}"))
            }
        };
        let mut held = std::mem::take(&mut self.rules.listed);
        let done = self.change(["listed", "listed6"], &mut held, &rules.listed);
        self.rules.listed = held;
        done.map_err(full("networks that the management port is open to"))?;
        let mut held = std::mem::take(&mut self.rules.spared);
        let done = self.change(["spared", "spared6"], &mut held, &rules.spared);
        self.rules.spared = held;
        done.map_err(full("networks that are never blocked"))?;
        if self.rules.served != rules.served {
            let mut words = [0_u64; 1_024];
            for port in &rules.served {
                words.iter_mut().skip(usize::from(port >> 6)).take(1).for_each(|word| *word |= 1 << (port & 63));
            }
            let mut table = self.array("served")?;
            (0..).zip(words).try_for_each(|(at, word)| table.set(at, &word, 0)).map_err(refused)?;
            self.rules.served.clone_from(&rules.served);
        }
        if self.rules.knock != rules.knock {
            let mut table = self.array("sequence")?;
            let ports = rules.knock.iter().map(|port| u32::from(*port)).chain(std::iter::repeat(0)).take(STEPS);
            (0..).zip(ports).try_for_each(|(at, port)| table.set(at, &port, 0)).map_err(refused)?;
            self.rules.knock.clone_from(&rules.knock);
        }
        self.array("settings")?.set(0, &settings(rules, UNUSED), 0).map_err(refused)?;
        self.rules = rules.clone();
        Ok(())
    }

    /// Has it drop what comes from these, and from nobody else. Each is what one
    /// client can hold. Answers with how many there was no room for.
    ///
    /// # Errors
    /// When a table cannot be read.
    pub fn block(&mut self, wanted: &BTreeSet<IpAddr>) -> Result<usize> {
        let gone: Vec<IpAddr> = self.blocked.difference(wanted).copied().collect();
        for ip in gone {
            self.set_blocked(ip, false)?;
            self.blocked.remove(&ip);
        }
        let new: Vec<IpAddr> = wanted.difference(&self.blocked).copied().collect();
        let mut left = 0;
        for ip in new {
            match self.set_blocked(ip, true) {
                Ok(()) => drop(self.blocked.insert(ip)),
                // The gateway turns them away itself.
                Err(_) => left += 1,
            }
        }
        Ok(left)
    }

    fn set_blocked(&mut self, ip: IpAddr, is_new: bool) -> Result<()> {
        match ip {
            IpAddr::V4(ip) => put(&mut self.hash("blocked")?, &ip.octets(), is_new),
            IpAddr::V6(ip) => {
                let [a, b, c, d, e, f, g, h, ..] = ip.octets();
                put(&mut self.hash("blocked6")?, &[a, b, c, d, e, f, g, h], is_new)
            }
        }
    }

    /// How many it blocks.
    pub fn blocked(&self) -> usize {
        self.blocked.len()
    }

    /// The packets it dropped, for each of [`REASONS`].
    pub fn drops(&self) -> [u64; REASONS.len()] {
        let table = self.program.map("drops").and_then(|map| PerCpuArray::<&MapData, u64>::try_from(map).ok());
        let mut out = [0; REASONS.len()];
        if let Some(table) = table {
            (0..).zip(&mut out).for_each(|(at, sum)| *sum = table.get(&at, 0).map_or(0, |each| each.iter().sum()));
        }
        out
    }

    /// Who sent the most packets, and how many.
    pub fn busiest(&self, most: usize) -> Vec<(IpAddr, u64)> {
        let mut all: Vec<(IpAddr, u64)> = Vec::new();
        if let Some(table) = self.program.map("seen").and_then(|map| HashMap::<&MapData, [u8; 4], u64>::try_from(map).ok()) {
            all.extend(table.iter().flatten().map(|(ip, count)| (ip.into(), count)));
        }
        if let Some(table) = self.program.map("seen6").and_then(|map| HashMap::<&MapData, [u8; 16], u64>::try_from(map).ok()) {
            all.extend(table.iter().flatten().map(|(ip, count)| (ip.into(), count)));
        }
        all.sort_unstable_by_key(|(ip, count)| (std::cmp::Reverse(*count), *ip));
        all.truncate(most);
        all
    }
}

/// An interface, by what the kernel knows it by.
fn at(index: u32) -> NetworkInterface<'static> {
    index.into()
}

/// A table of the filter that has something or has it not.
trait Table<K> {
    fn insert(&mut self, key: &K) -> std::result::Result<(), aya::maps::MapError>;
    fn remove(&mut self, key: &K) -> std::result::Result<(), aya::maps::MapError>;
}

impl<K: Pod> Table<K> for HashMap<&mut MapData, K, u8> {
    fn insert(&mut self, key: &K) -> std::result::Result<(), aya::maps::MapError> {
        HashMap::insert(self, key, &1, 0)
    }
    fn remove(&mut self, key: &K) -> std::result::Result<(), aya::maps::MapError> {
        HashMap::remove(self, key)
    }
}

impl<K: Pod> Table<Key<K>> for LpmTrie<&mut MapData, K, u8> {
    fn insert(&mut self, key: &Key<K>) -> std::result::Result<(), aya::maps::MapError> {
        LpmTrie::insert(self, key, &1, 0)
    }
    fn remove(&mut self, key: &Key<K>) -> std::result::Result<(), aya::maps::MapError> {
        LpmTrie::remove(self, key)
    }
}

fn put<K>(table: &mut impl Table<K>, key: &K, is_new: bool) -> Result<()> {
    if is_new { table.insert(key) } else { table.remove(key) }.map_err(|e| refused(cause(&e)))
}

/// The networks, as the tables have them.
pub fn prefixes<'a>(networks: impl IntoIterator<Item = &'a Network>) -> BTreeSet<(IpAddr, u8)> {
    networks.into_iter().map(Network::prefix).collect()
}

#[cfg(test)]
#[path = "kernel_tests.rs"]
mod tests;
