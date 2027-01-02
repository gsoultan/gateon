// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What one core counts about the paths, hosts and clients of its requests.
//!
//! A request holds on to the lines it is counted on, so it looks for them
//! once. Nothing is allocated for a path and a client that are known.

use std::borrow::Borrow;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::rc::Rc;

use crate::domain::ranked::Sums;
use crate::domain::unusual::Ills;
use crate::usecase::Counts;

/// How many paths, and how many clients, are told apart until the next time
/// they are handed over.
const MOST: usize = 2_048;
/// The longest host and the longest path, in bytes.
const LONGEST: (usize, usize) = (253, 256);
/// What is between the two: neither has one.
const BETWEEN: char = '\n';
/// Under what those are that no route took. Strangers make up hosts and
/// paths, and there is nothing behind them.
const NO_ROUTE: &str = "(no route)";

/// How many paths of one client are told apart until then.
const PATHS: usize = 32;

/// What is counted of one path, or of one client.
#[derive(Debug, Default)]
pub struct Line {
    sums: Cell<Sums>,
    /// What got a client nowhere.
    ills: RefCell<Ills>,
}

/// How a request got its client nowhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ill {
    /// Its credentials were refused.
    Refused,
    /// It was an attack.
    Attack,
    /// There is nothing where it went.
    Lost,
}

impl Line {
    /// A request is over.
    pub fn add(&self, more: Sums) {
        let mut sums = self.sums.get();
        sums += more;
        self.sums.set(sums);
    }

    /// A request for `path`, which is a hash, got its client nowhere.
    pub fn fail(&self, how: Ill, path: u64) {
        let mut ills = self.ills.borrow_mut();
        let count = match how {
            Ill::Refused => &mut ills.refused,
            Ill::Attack => &mut ills.attacks,
            Ill::Lost => &mut ills.lost,
        };
        *count = count.saturating_add(1);
        ills.went(path, PATHS);
    }
}

type Lines<K> = HashMap<K, Rc<Line>>;

/// What one core counts.
#[derive(Debug, Default)]
pub struct Crowd {
    places: RefCell<Lines<Box<str>>>,
    clients: RefCell<Lines<IpAddr>>,
    /// Where a name is put together.
    name: RefCell<String>,
    /// Those of whom there are too many.
    others: Rc<Line>,
    strangers: Rc<Line>,
}

fn line<K: Borrow<Q> + Eq + Hash, Q: Eq + Hash + ?Sized>(
    lines: &mut Lines<K>,
    (name, most): (&Q, usize),
    own: impl FnOnce(&Q) -> K,
) -> Option<Rc<Line>> {
    if let Some(line) = lines.get(name) {
        return Some(line.clone());
    }
    (lines.len() < most).then(|| lines.entry(own(name)).or_default().clone())
}

/// Puts what can be shown of `text` behind `name`, at most `most` bytes of it.
fn put(name: &mut String, text: &str, most: usize, change: impl Fn(char) -> char) {
    let end = name.len() + most;
    for letter in text.chars() {
        if name.len() + letter.len_utf8() > end {
            return;
        }
        name.push(if letter.is_control() { ' ' } else { change(letter) });
    }
}

/// A host without its port.
fn bare(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((bare, port)) if port.bytes().all(|b| b.is_ascii_digit()) && (bare.ends_with(']') || !bare.contains(':')) => bare,
        _ => host,
    }
}

/// The host and the path that are in a name.
fn apart(name: &str) -> (String, String) {
    let (host, path) = name.split_once(BETWEEN).unwrap_or((name, ""));
    (host.to_owned(), path.to_owned())
}

impl Crowd {
    /// The line of a path of a host, which a route has taken.
    pub fn place(&self, host: &str, path: &str) -> Rc<Line> {
        let (mut name, mut places) = (self.name.borrow_mut(), self.places.borrow_mut());
        name.clear();
        put(&mut name, bare(host).trim_end_matches('.'), LONGEST.0, |letter| letter.to_ascii_lowercase());
        name.push(BETWEEN);
        let own = |name: &str| name.into();
        let length = name.len();
        put(&mut name, path, LONGEST.1, |letter| letter);
        line(&mut places, (&**name, MOST), own).unwrap_or_else(|| {
            // At least it is known for which host it was.
            name.truncate(length);
            line(&mut places, (&**name, 2 * MOST), own).unwrap_or_else(|| self.others.clone())
        })
    }

    /// The line of what no route took.
    pub fn astray(&self) -> Rc<Line> {
        self.place(NO_ROUTE, NO_ROUTE)
    }

    /// The line of a client.
    pub fn client(&self, client: IpAddr) -> Rc<Line> {
        let found = line(&mut self.clients.borrow_mut(), (&client, MOST), |client| *client);
        found.unwrap_or_else(|| self.strangers.clone())
    }

    /// What was counted since it was last asked. Lines with nothing on them
    /// that no request holds are gone afterwards.
    pub fn hand_over(&self) -> Counts {
        fn taken<K: Eq + Hash, T>(lines: &mut Lines<K>, name: impl Fn(&K) -> T) -> Vec<(T, Sums)> {
            let mut all = Vec::new();
            lines.retain(|key, line| {
                let sums = line.sums.take();
                let is_idle = sums == Sums::default();
                if !is_idle {
                    all.push((name(key), sums));
                }
                !is_idle || Rc::strong_count(line) > 1
            });
            all
        }
        let mut places = taken(&mut self.places.borrow_mut(), |name| apart(name));
        let others = self.others.sums.take();
        places.extend((others != Sums::default()).then(|| (<_>::default(), others)));
        let mut clients = self.clients.borrow_mut();
        let ills = clients.iter().filter(|(_, line)| line.ills.borrow().count() > 0);
        let ills = ills.map(|(client, line)| (*client, line.ills.take())).collect();
        self.strangers.ills.take();
        Counts { places, clients: taken(&mut clients, |client| *client), strangers: self.strangers.sums.take(), ills }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: Sums = Sums { requests: 1, taken: 2, sent: 3, micros: 4 };

    fn places(crowd: &Crowd) -> Vec<(String, String, u64)> {
        let mut all: Vec<_> =
            crowd.hand_over().places.into_iter().map(|((host, path), sums)| (host, path, sums.requests)).collect();
        all.sort();
        all
    }

    fn named(host: &str, path: &str, requests: u64) -> (String, String, u64) {
        (host.into(), path.into(), requests)
    }

    #[test]
    fn a_host_is_the_same_however_it_is_written_and_nothing_in_a_name_is_dangerous() {
        let crowd = Crowd::default();
        for host in ["A.example", "a.example:8443", "a.example."] {
            crowd.place(host, "/a").add(ONE);
        }
        crowd.place("[::1]:80", "/\0\n\u{1b}").add(ONE);
        crowd.place("::1", &"\u{e9}".repeat(400)).add(ONE);
        crowd.astray().add(ONE);
        let long = "\u{e9}".repeat(128);
        let wanted =
            [named(NO_ROUTE, NO_ROUTE, 1), named("::1", &long, 1), named("[::1]", "/   ", 1), named("a.example", "/a", 3)];
        assert_eq!(places(&crowd), wanted);
    }

    #[test]
    fn what_a_request_holds_is_counted_after_it_was_handed_over() {
        let crowd = Crowd::default();
        let line = crowd.place("a.example", "/a");
        for _ in 0..3 {
            assert!(places(&crowd).is_empty());
        }
        line.add(ONE);
        drop(line);
        assert_eq!(places(&crowd), [named("a.example", "/a", 1)]);
        assert!(places(&crowd).is_empty() && crowd.places.borrow().is_empty());
    }

    #[test]
    fn a_flood_of_names_takes_no_more_room_and_all_of_it_is_counted() {
        let crowd = Crowd::default();
        for n in 0..20_000_u32 {
            crowd.place("a.example", &format!("/{n}")).add(ONE);
            crowd.place(&format!("{n}.example"), "/").add(ONE);
            crowd.client(IpAddr::from(n.to_be_bytes())).add(ONE);
        }
        assert!(crowd.places.borrow().len() <= 2 * MOST && crowd.clients.borrow().len() <= MOST);
        let counts = crowd.hand_over();
        let all = |requests: u64, sums: &Sums| requests + sums.requests;
        assert_eq!(counts.places.iter().fold(0, |n, (_, sums)| all(n, sums)), 40_000);
        assert_eq!(counts.clients.iter().fold(counts.strangers.requests, |n, (_, sums)| all(n, sums)), 20_000);
        let of_host = counts.places.iter().filter(|((host, _), _)| host == "a.example");
        assert_eq!(of_host.fold(0, |n, (_, sums)| all(n, sums)), 20_000);
    }
}
