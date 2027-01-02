// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! When attacks are enough to turn somebody away for them.
//!
//! A build of client on one network may be many people, and so may an
//! address. So only attacks count, several within minutes, and only as long
//! as they come from few: where many do it, it is a mistake of a rule or
//! something that no block of this kind is for.

use std::hash::Hash;
use std::net::IpAddr;

use super::bounded::Bounded;
use super::threat::Outcome;

/// How long an attack counts, in microseconds.
pub const WINDOW: i64 = 10 * 60 * 1_000_000;
/// How many builds have to attack from one address before all of it is turned
/// away. An office with a few infected machines has fewer; one that is
/// another client with every connection has soon so many.
pub const BUILDS: usize = 5;

/// Whether a finding that is held against its client is an attack. A limit
/// somebody ran into is none, nor is a country they are in, nor a refusal
/// that follows from another.
pub fn is_attack(kind: &str, category: &str, outcome: Outcome) -> bool {
    match kind {
        "honeypot_triggered" => true,
        "waf_reputation_block" => false,
        _ => outcome == Outcome::Blocked && (kind.starts_with("waf_") || category == "malware"),
    }
}

/// How much is enough.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Enough {
    /// So many attacks of a build on a network.
    pub attacks: i64,
    /// From so many addresses at the most.
    pub addresses: usize,
}

/// Attacks of a build on a network.
#[derive(Debug)]
struct Attacks {
    since: i64,
    count: i64,
    /// From where: one more than may be at the most, for then it is settled.
    from: Vec<IpAddr>,
}

/// What speaks for turning somebody away.
#[derive(Debug)]
pub struct Evidence {
    builds: Bounded<String, Attacks>,
    /// Which builds attacked from an address, and when each last did.
    addresses: Bounded<IpAddr, Vec<(String, i64)>>,
}

/// Adds `more` of somebody to what is there of them, or to nothing.
fn add<K: Eq + Hash + Clone, V>(to: &mut Bounded<K, V>, who: &K, none: V, more: impl FnOnce(&mut V) -> bool) -> bool {
    if let Some(known) = to.get(who) {
        return more(known);
    }
    let mut new = none;
    let is_enough = more(&mut new);
    to.insert(who.clone(), new);
    is_enough
}

impl Evidence {
    /// Remembers so many of each.
    pub fn new(most: usize) -> Self {
        Self { builds: Bounded::new(most), addresses: Bounded::new(most) }
    }

    /// `count` attacks of `build`, which is one on a network, from an
    /// address. Returns whether that is enough to turn the build away there.
    pub fn of_build(&mut self, build: &String, from: IpAddr, count: i64, at: i64, enough: Enough) -> bool {
        add(&mut self.builds, build, Attacks { since: at, count: 0, from: Vec::new() }, |known| {
            if at - known.since > WINDOW {
                *known = Attacks { since: at, count: 0, from: Vec::new() };
            }
            known.count = known.count.saturating_add(count);
            if known.from.len() <= enough.addresses && !known.from.contains(&from) {
                known.from.push(from);
            }
            known.count >= enough.attacks && known.from.len() <= enough.addresses
        })
    }

    /// An attack of a build from `address`. Returns whether those are enough
    /// to turn the address away.
    pub fn of_address(&mut self, address: IpAddr, class: &str, at: i64) -> bool {
        add(&mut self.addresses, &address, Vec::new(), |known| {
            known.retain(|(_, last)| at - last <= WINDOW);
            let is_room = known.len() < BUILDS;
            match known.iter_mut().find(|(one, _)| one == class) {
                Some((_, last)) => *last = at.max(*last),
                None if is_room => known.push((class.to_owned(), at)),
                None => {}
            }
            known.len() >= BUILDS
        })
    }

    /// Forgets what a build did: it was turned away for that, or let back in.
    pub fn forget_build(&mut self, build: &String) {
        self.builds.remove(build);
    }

    /// The same for an address.
    pub fn forget_address(&mut self, address: &IpAddr) {
        self.addresses.remove(address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENOUGH: Enough = Enough { attacks: 3, addresses: 2 };

    fn ip(n: u8) -> IpAddr {
        [203, 0, 113, n].into()
    }

    #[test]
    fn only_an_attack_is_one() {
        for (kind, category, outcome, is) in [
            ("waf_blocked", "sqli", Outcome::Blocked, true),
            ("waf_blocked", "sqli", Outcome::Detected, false),
            ("waf_detected", "sqli", Outcome::Detected, false),
            ("waf_reputation_block", "reputation", Outcome::Blocked, false),
            ("honeypot_triggered", "trap", Outcome::Detected, true),
            ("file_rejected", "malware", Outcome::Blocked, true),
            ("rate_limit", "dos", Outcome::Blocked, false),
            ("geoip_block", "geo", Outcome::Blocked, false),
            ("bot_detected", "bot", Outcome::Blocked, false),
            ("ip_mitigation", "mitigation", Outcome::Blocked, false),
        ] {
            assert_eq!(is_attack(kind, category, outcome), is, "{kind} {outcome:?}");
        }
    }

    #[test]
    fn a_build_is_turned_away_for_several_attacks_of_few() {
        let mut all = Evidence::new(100);
        let mut add = |build: &str, from, count, at| all.of_build(&build.to_owned(), ip(from), count, at, ENOUGH);
        assert!(!add("a", 1, 1, 0) && !add("a", 1, 1, 1) && add("a", 2, 1, 2));
        assert!(!add("a", 3, 9, 3) && !add("a", 1, 9, 4), "that is a crowd");
        assert!(!add("b", 1, 2, 0) && !add("b", 1, 2, WINDOW + 1), "what is long ago does not count");
        assert!(add("b", 1, 1, WINDOW + 2) && add("c", 1, 3, 0));
        all.forget_build(&"b".to_owned());
        assert!(!all.of_build(&"b".to_owned(), ip(1), 1, WINDOW + 3, ENOUGH));
    }

    #[test]
    fn an_address_is_turned_away_for_one_build_after_another() {
        let mut all = Evidence::new(100);
        let classes = ["a", "b", "c", "d", "e", "f"];
        let mut add = |class: &str, at| all.of_address(ip(1), class, at);
        assert!((0..50).all(|n| !add("a", n)), "one of them as often as it likes");
        assert!(classes.iter().take(4).all(|class| !add(class, 60)) && add("e", 61) && add("f", 62));
        assert!(!add("a", 63 + WINDOW), "those before are over");
        all.forget_address(&ip(1));
        assert!(classes.iter().take(4).all(|class| !all.of_address(ip(1), class, 64 + WINDOW)));
    }

    #[test]
    fn a_crowd_takes_no_more_than_its_room() {
        let mut all = Evidence::new(100);
        for n in 0..1_000_u32 {
            all.of_build(&n.to_string(), ip(1), 1, 0, ENOUGH);
            all.of_address(IpAddr::V4(n.into()), "a", 0);
        }
        assert!(all.builds.len() <= 100 && all.addresses.len() <= 100);
    }
}
