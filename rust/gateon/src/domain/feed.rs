// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Lists of addresses that somebody else knows as malicious, and how much of
//! them is believed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use super::network::Network;

/// What one network of a list may leave open: a /8, or a /32 of version 6.
/// More than that is no word about anybody, and would be an outage.
const OPEN: (u8, u8) = (24, 96);
/// What a run of addresses takes of either family.
const SIZE: (u64, u64) = (8, 32);
/// From how many runs on the first half of an address is looked up instead
/// of searched for.
const MANY: usize = 1024;

/// How much all lists together may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    /// How many runs of addresses.
    pub entries: u64,
    /// How much memory.
    pub bytes: u64,
    /// How many addresses of version 4.
    pub v4: u64,
    /// How many networks of version 6 such as one customer has.
    pub v6: u64,
}

/// What of a list is not in force.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Left {
    /// Lines that name no address.
    pub unread: u64,
    /// Networks that are too large, and the first of them.
    pub wide: (u64, Option<String>),
    /// Entries there was no room for.
    pub many: u64,
    /// Entries with which the lists would have had too much of the Internet.
    pub broad: u64,
}

/// Addresses from the first to the last, in order and apart from each other.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct List {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

/// Puts runs in order, and those in one that touch or overlap.
fn in_order<T: Copy + Ord>(runs: &mut Vec<(T, T)>) {
    runs.sort_unstable();
    runs.dedup_by(|next, last| {
        let is_within = next.0 <= last.1;
        if is_within {
            last.1 = last.1.max(next.1);
        }
        is_within
    });
    runs.shrink_to_fit();
}

fn has<T: Copy + Ord>(runs: &[(T, T)], ip: T) -> bool {
    let after = runs.partition_point(|(first, _)| *first <= ip);
    after.checked_sub(1).and_then(|at| runs.get(at)).is_some_and(|(_, last)| ip <= *last)
}

/// How many customers' networks of version 6 a run is in.
fn customers((first, last): (u128, u128)) -> u64 {
    u64::try_from((last >> 64) - (first >> 64)).unwrap_or(u64::MAX).saturating_add(1)
}

impl List {
    /// Reads a list: an address or a network at the start of each line, with
    /// whatever its publisher says about it behind that.
    ///
    /// # Errors
    /// Why it is none. A page that says something went wrong is no list
    /// without entries.
    pub fn read(text: &[u8]) -> Result<(Self, Left), String> {
        let text = std::str::from_utf8(text).map_err(|_| "it is no text")?;
        let (mut list, mut left) = (Self::default(), Left::default());
        for line in text.lines() {
            let said = line.split(['#', ';']).next().unwrap_or_default().trim();
            let Some(said) = said.split([' ', '\t', ',']).next().filter(|said| !said.is_empty()) else { continue };
            match Network::parse(said) {
                Some(network) => list.add(said, &network, &mut left),
                None => left.unread += 1,
            }
        }
        if list.is_empty() && left.unread > 0 {
            return Err("it names no addresses".into());
        }
        in_order(&mut list.v4);
        in_order(&mut list.v6);
        Ok((list, left))
    }

    fn add(&mut self, said: &str, network: &Network, left: &mut Left) {
        let (open, is_v4) = network.open_bits();
        let (first, last) = network.span();
        // One of version 4 may be written as one of version 6.
        let mapped = Ipv6Addr::from_bits(first).to_ipv4_mapped().zip(Ipv6Addr::from_bits(last).to_ipv4_mapped());
        if open > if is_v4 || mapped.is_some() { OPEN.0 } else { OPEN.1 } {
            left.wide.0 += 1;
            left.wide.1.get_or_insert_with(|| said.to_owned());
        } else if let Some((first, last)) = mapped {
            self.v4.push((first.to_bits(), last.to_bits()));
        } else {
            self.v6.push((first, last));
        }
    }

    /// Lets go of what there is no room for, and takes the room for the rest.
    pub fn fit(&mut self, room: &mut Room, left: &mut Left) {
        let mut take = |bytes: u64, v4: u64, v6: u64| {
            if room.entries == 0 || room.bytes < bytes {
                left.many += 1;
                return false;
            }
            if room.v4 < v4 || room.v6 < v6 {
                left.broad += 1;
                return false;
            }
            (room.entries, room.bytes, room.v4, room.v6) = (room.entries - 1, room.bytes - bytes, room.v4 - v4, room.v6 - v6);
            true
        };
        self.v4.retain(|(first, last)| take(SIZE.0, u64::from(last - first) + 1, 0));
        self.v6.retain(|run| take(SIZE.1, 0, customers(*run)));
    }

    /// How many runs of addresses it has.
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// How much memory it takes.
    pub fn bytes(&self) -> u64 {
        self.v4.len() as u64 * SIZE.0 + self.v6.len() as u64 * SIZE.1
    }
}

/// All lists in one, for every request to be looked up in.
#[derive(Debug, Default)]
pub struct Index {
    all: Arc<List>,
    /// By the first half of an address of version 4, the first run that
    /// begins with that or more; empty when there are few. A search through
    /// a million is twenty looks at memory far apart, and this leaves a few.
    halves: Vec<u32>,
}

impl Index {
    /// Of these lists.
    pub fn of(lists: &[Arc<List>]) -> Self {
        let all = match lists {
            [one] => one.clone(),
            lists => {
                let mut all = List::default();
                lists.iter().for_each(|list| {
                    all.v4.extend_from_slice(&list.v4);
                    all.v6.extend_from_slice(&list.v6);
                });
                in_order(&mut all.v4);
                in_order(&mut all.v6);
                Arc::new(all)
            }
        };
        let halves = if all.v4.len() < MANY { Vec::new() } else { halves(&all.v4) };
        Self { all, halves }
    }

    /// Whether an address is on any of them. The addresses nobody has on the
    /// Internet are on none: some lists have them for routers, which are to
    /// take none from outside, and here it would be whoever is next door.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => has(self.near(ip), ip.to_bits()) && !is_next_door(ip),
            IpAddr::V6(ip) => {
                has(&self.all.v6, ip.to_bits()) && !(ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_loopback())
            }
        }
    }

    /// The runs an address can be in.
    fn near(&self, ip: Ipv4Addr) -> &[(u32, u32)] {
        let half = (ip.to_bits() >> 16) as usize;
        let (Some(from), Some(to)) = (self.halves.get(half), self.halves.get(half + 1)) else { return &self.all.v4 };
        // The one before may reach into this half.
        self.all.v4.get((*from as usize).saturating_sub(1)..*to as usize).unwrap_or_default()
    }

    /// What it takes of memory.
    pub fn bytes(&self) -> u64 {
        self.all.bytes() + self.halves.len() as u64 * 4
    }

    /// How many runs of addresses there are.
    pub fn len(&self) -> usize {
        self.all.len()
    }
}

fn halves(runs: &[(u32, u32)]) -> Vec<u32> {
    let mut halves = Vec::with_capacity((1 << 16) + 1);
    let mut at = 0;
    for half in 0..1 << 16 {
        at += runs.get(at..).unwrap_or_default().iter().take_while(|(first, _)| first >> 16 < half).count();
        halves.push(u32::try_from(at).unwrap_or(u32::MAX));
    }
    halves.push(u32::try_from(runs.len()).unwrap_or(u32::MAX));
    halves
}

/// Whether only somebody in the same network can have it, or behind the same
/// provider.
fn is_next_door(ip: Ipv4Addr) -> bool {
    let is_of_a_provider = ip.to_bits() & 0xffc0_0000 == 0x6440_0000;
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || is_of_a_provider
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: Room = Room { entries: 1 << 20, bytes: 1 << 30, v4: 1 << 28, v6: 1 << 32 };

    fn index(texts: &[&str]) -> Result<Index, String> {
        let lists = texts.iter().map(|text| List::read(text.as_bytes()).map(|(list, _)| Arc::new(list)));
        Ok(Index::of(&lists.collect::<Result<Vec<_>, _>>()?))
    }

    fn is_on(index: &Index, ip: &str) -> bool {
        ip.parse().is_ok_and(|ip| index.contains(ip))
    }

    #[test]
    fn a_line_begins_with_whom_it_is_about() -> Result<(), String> {
        let text = "# a list\n203.0.113.7\n 198.51.100.0/24 ; SBL1\r\n192.0.2.1,2026-01-01,3\n2001:db8::/33 # x\n\n\
                    ::ffff:203.0.113.9\n192.0.0.0/8\n0.0.0.0/0\n::/0\n::ffff:0:0/96\n2001::/31\nword\n";
        let (list, left) = List::read(text.as_bytes())?;
        let wide = (4, Some("0.0.0.0/0".to_owned()));
        assert_eq!((list.len(), left), (5, Left { unread: 1, wide, ..Left::default() }));
        let index = Index::of(&[Arc::new(list)]);
        for ip in ["203.0.113.7", "::ffff:203.0.113.7", "198.51.100.255", "203.0.113.9", "2001:db8:7fff::1", "192.1.2.3"] {
            assert!(is_on(&index, ip), "{ip}");
        }
        for ip in ["203.0.113.8", "198.51.101.0", "2001:db8:8000::1", "192.168.0.1", "::1"] {
            assert!(!is_on(&index, ip), "{ip}");
        }
        assert_eq!(List::read(b"# nobody today\n")?.0.len(), 0);
        assert!(List::read(b"<html>\n<h1>Too many requests</h1>").is_err() && List::read(&[0xff]).is_err());
        Ok(())
    }

    #[test]
    fn who_is_next_door_is_on_no_list() -> Result<(), String> {
        let index = index(&["10.0.0.0/8\n127.0.0.0/8\n169.254.0.0/16\n172.16.0.0/12\n100.64.0.0/10\nfc00::/32\nfe80::/32\n::1"])?;
        for ip in ["10.1.2.3", "127.0.0.1", "169.254.1.1", "172.16.0.1", "100.100.0.1", "fc00::1", "fe80::1", "::1"] {
            assert!(!is_on(&index, ip), "{ip}");
        }
        Ok(())
    }

    #[test]
    fn many_are_found_as_few_are() -> Result<(), String> {
        // Every third /24 of a part of the Internet, and one over many halves.
        let mut text: String =
            (0..6000).map(|n| format!("{}.{}.{}.0/24\n", 20 + n * 3 / 65536, n * 3 / 256 % 256, n * 3 % 256)).collect();
        text.push_str("30.0.0.0/8\n");
        let index = index(&[&text, "40.1.2.3\n30.1.1.1"])?;
        assert_eq!((index.len(), index.halves.len()), (6002, 65537));
        for n in 0u32..18_000 {
            let ip = Ipv4Addr::from_bits((20 << 24) + (n << 8) + 9);
            assert_eq!(index.contains(ip.into()), n % 3 == 0, "{ip}");
        }
        for (ip, is_there) in [
            ("30.0.0.0", true),
            ("30.200.3.4", true),
            ("30.255.255.255", true),
            ("31.0.0.0", false),
            ("40.1.2.3", true),
            ("40.1.2.4", false),
        ] {
            assert_eq!(is_on(&index, ip), is_there, "{ip}");
        }
        assert!(!is_on(&index, "0.0.0.0") && !is_on(&index, "255.255.255.255"));
        Ok(())
    }

    #[test]
    fn there_is_room_for_so_much_of_all_lists() -> Result<(), String> {
        let text = "1.0.0.0/8\n2.0.0.0\n3.0.0.0\n2001:db8::/48\n2001:db9::";
        for (room, kept, many, broad) in [
            (ALL, 5, 0, 0),
            (Room { entries: 2, ..ALL }, 2, 3, 0),
            (Room { bytes: 8 * 3 + 31, ..ALL }, 3, 2, 0),
            (Room { v4: 9, ..ALL }, 4, 0, 1),
            (Room { v6: 1 << 16, ..ALL }, 4, 0, 1),
        ] {
            let (mut list, mut left) = List::read(text.as_bytes())?;
            let mut rest = room;
            list.fit(&mut rest, &mut left);
            assert_eq!((list.len(), left.many, left.broad), (kept, many, broad), "{room:?}");
            assert_eq!(room.bytes - rest.bytes, list.bytes());
            // What is left is for the next list.
            let (mut next, mut left) = List::read(b"4.0.0.0/8")?;
            next.fit(&mut Room { v4: rest.v4.min(1 << 24), ..rest }, &mut left);
            assert_eq!(next.len(), usize::from(room == ALL || room.v6 == 1 << 16 || (room.bytes < 99 && rest.bytes >= 8)));
        }
        Ok(())
    }
}
