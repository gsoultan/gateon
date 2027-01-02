// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Gateways that tell each other how clients behave, so that whoever is
//! turned away at one of them does not go to the next.
//!
//! What is told is how somebody stands, and not what they did: the worse of
//! two counts, and it does no harm to hear the same again. So everything is
//! said three times and nothing is acknowledged.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Error, Level, Result};
use gateon_proto::v1;

use super::control::Control;
use super::link::Who;
use crate::data::shared_address::address_of;
use crate::domain::audit;
use crate::domain::gossip::{DEEDS, Deed, Letter, MEMBERS, PACKET, Seal, Terms};
use crate::domain::secret::random;

/// How often everything is said.
const TIMES: u8 = 3;
/// How many clients wait to be told of, and how many packets go to each
/// gateway at once. An attacker decides how many there are.
const MOST: (usize, usize) = (4_096, 8);
/// How many packets are read at once.
const READ: usize = 1_024;
/// How often a gateway says that it is there, and after how long without a
/// word it is not.
const HELLO: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(10));
/// How often it is looked up where the others are.
const LOOKED: Duration = Duration::from_secs(30);
/// How long a gateway that another one named is looked for.
const SOUGHT: Duration = Duration::from_secs(300);
/// How long others do not count who still say what was held against somebody
/// that was let in again: they say it until they hear of that.
const SETTLED: Duration = Duration::from_secs(5);
/// How often the same trouble is told.
const TOLD: Duration = Duration::from_secs(60);

/// What others are to be told.
#[derive(Debug, Default)]
pub(super) struct Gossip {
    is_on: AtomicBool,
    /// How often each has yet to be told of, and whether it was forgiven.
    news: Mutex<HashMap<Who, (u8, bool)>>,
    /// Who was let in again just now.
    forgiven: Mutex<HashMap<Who, Instant>>,
    /// Those who are there, by name.
    members: Mutex<Vec<String>>,
    sent: AtomicI64,
    received: AtomicI64,
    left_out: AtomicU64,
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Gossip {
    /// Something is new about this client.
    pub(super) fn note(&self, who: Who, is_forgiven: bool) {
        if !self.is_on.load(Relaxed) {
            return;
        }
        if is_forgiven {
            self.settle(who);
        }
        let mut news = lock(&self.news);
        if news.len() < MOST.0 || news.contains_key(&who) {
            news.insert(who, (TIMES, is_forgiven));
        } else {
            self.left_out.fetch_add(1, Relaxed);
        }
    }

    /// This client was let in again, and nothing older counts.
    pub(super) fn settle(&self, who: Who) {
        lock(&self.news).remove(&who);
        let mut forgiven = lock(&self.forgiven);
        forgiven.retain(|_, at| at.elapsed() < SETTLED);
        if forgiven.len() < MOST.0 {
            forgiven.insert(who, Instant::now());
        }
    }

    /// Whether what others say of this client may be older than that.
    pub(super) fn is_settled(&self, who: Who) -> bool {
        lock(&self.forgiven).get(&who).is_some_and(|at| at.elapsed() < SETTLED)
    }

    /// Some of it, which is said once more with that.
    fn next(&self) -> Vec<(Who, bool)> {
        let mut news = lock(&self.news);
        let next: Vec<_> = news.iter().take(MOST.1 * DEEDS).map(|(who, (_, is_forgiven))| (*who, *is_forgiven)).collect();
        for (who, _) in &next {
            let is_over = news.get_mut(who).is_none_or(|(times, _)| {
                *times -= 1;
                *times == 0
            });
            if is_over {
                news.remove(who);
            }
        }
        next
    }

    /// What the dashboard shows.
    pub(super) fn status(&self) -> v1::GossipStatus {
        let member_names = lock(&self.members).clone();
        v1::GossipStatus {
            enabled: self.is_on.load(Relaxed),
            members_count: i32::try_from(member_names.len()).unwrap_or(i32::MAX),
            member_names,
            messages_sent: self.sent.load(Relaxed),
            messages_received: self.received.load(Relaxed),
        }
    }
}

/// Another gateway.
#[derive(Debug)]
struct Member {
    name: String,
    heard: Instant,
    /// The newest of its words: the same one never counts twice.
    at: i64,
}

/// This gateway among others.
#[derive(Debug)]
struct Talk {
    terms: Terms,
    password: String,
    seal: Seal,
    socket: UdpSocket,
    me: u64,
    /// When it last said something, as it says it: no two words are of one
    /// moment.
    at: i64,
    /// Who was heard, by who they are and where.
    members: HashMap<(u64, SocketAddr), Member>,
    /// Where others may be, and until when they are looked for.
    places: HashMap<SocketAddr, Instant>,
    /// Where this gateway is itself.
    own: HashSet<SocketAddr>,
    looked: Option<Instant>,
    greeted: Option<Instant>,
}

/// What one job has of it.
#[derive(Debug, Default)]
pub struct Talking {
    talk: Option<Talk>,
    told: Option<(String, Instant)>,
}

impl Talk {
    fn new(terms: Terms, password: &str) -> Result<Self> {
        let at = terms.at.or_else(|| address_of(&terms.interface).map(IpAddr::V4)).unwrap_or(Ipv4Addr::UNSPECIFIED.into());
        let refused =
            |e: std::io::Error| Error::internal_msg(format!("other gateways cannot be heard at {at}:{}: {e}", terms.port));
        let socket = UdpSocket::bind((at, terms.port)).and_then(|socket| socket.set_nonblocking(true).map(|()| socket));
        Ok(Self {
            socket: socket.map_err(refused)?,
            seal: Seal::of(password)?,
            password: password.to_owned(),
            me: u64::from_be_bytes(random()?),
            terms,
            at: 0,
            members: HashMap::new(),
            places: HashMap::new(),
            own: HashSet::new(),
            looked: None,
            greeted: None,
        })
    }

    /// Somebody may be there, for a while.
    fn look_at(&mut self, place: SocketAddr, until: Instant) {
        if place.port() != 0 && !self.own.contains(&place) && (self.places.len() < MEMBERS || self.places.contains_key(&place)) {
            let known = self.places.entry(place).or_insert(until);
            *known = until.max(*known);
        }
    }

    /// The letters that came since, and whether some came at the wrong time.
    fn read(&mut self, now: i64) -> (Vec<(SocketAddr, Letter)>, bool) {
        let (mut all, mut is_late, mut packet) = (Vec::new(), false, [0; PACKET + 1]);
        for _ in 0..READ {
            let Ok((length, from)) = self.socket.recv_from(&mut packet) else { break };
            match self.seal.open(packet.get(..length.min(PACKET)).unwrap_or_default(), now) {
                Ok(letter) if letter.sender == self.me => drop(self.own.insert(from)),
                Ok(letter) => all.push((from, letter)),
                Err(is_time) => is_late |= is_time,
            }
        }
        (all, is_late)
    }

    /// Takes note of who said something. Whether it counts, and whether it
    /// was not there before.
    fn meet(&mut self, from: SocketAddr, letter: &Letter, now: Instant) -> (bool, bool) {
        let member = self.members.get(&(letter.sender, from));
        if member.is_some_and(|member| letter.at <= member.at) || (member.is_none() && self.members.len() >= MEMBERS) {
            return (false, false);
        }
        let is_new = member.is_none();
        self.members.insert((letter.sender, from), Member { name: letter.name.clone(), heard: now, at: letter.at });
        self.look_at(from, now + SOUGHT);
        letter.members.iter().for_each(|place| self.look_at(*place, now + SOUGHT));
        (true, is_new)
    }

    /// Lets go of who is not there any more.
    fn forget(&mut self, now: Instant) {
        self.members.retain(|_, member| now.duration_since(member.heard) < HELLO.1);
        let own = &self.own;
        self.places.retain(|place, until| *until > now && !own.contains(place));
    }

    /// Says this to everybody. How many packets left.
    fn say(&mut self, name: &str, deeds: &[Deed]) -> Result<i64> {
        let members: Vec<_> = self.members.keys().map(|(_, place)| *place).collect();
        let mut sent = 0;
        let parts: Vec<&[Deed]> = if deeds.is_empty() { vec![&[]] } else { deeds.chunks(DEEDS).collect() };
        for deeds in parts {
            self.at = audit::now().max(self.at + 1);
            let letter =
                Letter { sender: self.me, at: self.at, name: name.to_owned(), members: members.clone(), deeds: deeds.to_vec() };
            let packet = self.seal.close(&letter)?;
            // One that is not there is no trouble: it may be again.
            sent += self.places.keys().filter(|place| self.socket.send_to(&packet, place).is_ok()).count();
        }
        Ok(i64::try_from(sent).unwrap_or(i64::MAX))
    }
}

impl Talking {
    fn failed(&mut self, control: &Control, why: &str) {
        if self.told.as_ref().is_some_and(|(before, at)| before == why && at.elapsed() < TOLD) {
            return;
        }
        self.told = Some((why.to_owned(), Instant::now()));
        control.log(Level::Error, "gateways do not hear of each other's clients", &[("err", &why)]);
    }
}

impl Control {
    /// Begins to talk, or ends, as the settings have it.
    fn talk_as_set(&self, talking: &mut Talking) {
        let config = self.config();
        let mut ha = config.ha.clone().unwrap_or_default();
        if let Some(interface) = &self.env.start.own_part.0 {
            ha.interface.clone_from(interface);
        }
        let terms = match Terms::of(&ha) {
            Ok(terms) => terms,
            Err(e) => return talking.failed(self, &e.message),
        };
        if talking.talk.as_ref().is_some_and(|talk| Some(&talk.terms) == terms.as_ref() && talk.password == ha.auth_pass) {
            return;
        }
        // The port has to be free before it is taken again.
        talking.talk = None;
        match terms.map(|terms| Talk::new(terms, &ha.auth_pass)).transpose() {
            Ok(talk) => talking.talk = talk,
            Err(e) => talking.failed(self, &e.message),
        }
        let gossip = &self.conduct.gossip;
        gossip.is_on.store(talking.talk.is_some(), Relaxed);
        if talking.talk.is_none() {
            lock(&gossip.news).clear();
            lock(&gossip.members).clear();
        }
    }

    /// Hears what the others say, and tells them what is new.
    pub async fn gossip(&self, talking: &mut Talking) {
        self.talk_as_set(talking);
        let Some(talk) = &mut talking.talk else { return };
        let now = Instant::now();
        if talk.looked.is_none_or(|looked| now.duration_since(looked) >= LOOKED) {
            talk.looked = Some(now);
            let peers = talk.terms.peers.clone();
            let look = move || peers.iter().filter_map(|peer| peer.to_socket_addrs().ok()).flatten().collect::<Vec<_>>();
            let found = kinetio::spawn_blocking(look).await;
            let is_v4 = talk.socket.local_addr().is_ok_and(|at| at.is_ipv4());
            found.into_iter().filter(|place| place.is_ipv4() == is_v4).for_each(|place| talk.look_at(place, now + LOOKED * 3));
        }
        if self.hear_gossip(talk) {
            talking.failed(self, "the clock of another gateway is more than ten seconds off, and it is not believed");
        }
        let Some(talk) = &mut talking.talk else { return };
        if let Err(e) = self.tell_gossip(talk) {
            talking.failed(self, &e.message);
        }
    }

    /// Learns what came. Whether some of it came at the wrong time.
    fn hear_gossip(&self, talk: &mut Talk) -> bool {
        let (now, gossip) = (Instant::now(), &self.conduct.gossip);
        let (letters, is_late) = talk.read(audit::now());
        for (from, letter) in letters {
            let (counts, is_new) = talk.meet(from, &letter, now);
            if !counts {
                continue;
            }
            gossip.received.fetch_add(1, Relaxed);
            // Whom this gateway never turns away it does not for another.
            let learned = letter.deeds.iter().filter(|deed| deed.is_forgiven || self.why_never_blocked(deed.client).is_none());
            learned.for_each(|deed| self.conduct.learn(deed));
            if is_new {
                self.log(Level::Info, "another gateway is there", &[("name", &letter.name), ("at", &from)]);
                self.conduct.tell_all();
            }
        }
        talk.forget(now);
        is_late
    }

    fn tell_gossip(&self, talk: &mut Talk) -> Result<()> {
        let (now, gossip) = (Instant::now(), &self.conduct.gossip);
        let left_out = gossip.left_out.swap(0, Relaxed);
        if left_out > 0 {
            self.log(Level::Warn, "other gateways do not hear of every client: there are too many", &[("left_out", &left_out)]);
        }
        let deeds: Vec<_> = gossip.next().into_iter().map(|(who, is_forgiven)| self.conduct.deed(who, is_forgiven)).collect();
        if deeds.is_empty() && talk.greeted.is_some_and(|greeted| now.duration_since(greeted) < HELLO.0) {
            return Ok(());
        }
        talk.greeted = Some(now);
        let name = self.keep_traces().node;
        gossip.sent.fetch_add(talk.say(&name, &deeds)?, Relaxed);
        let mut members: Vec<_> = talk.members.values().map(|member| member.name.clone()).collect();
        members.sort_unstable();
        members.insert(0, name);
        *lock(&gossip.members) = members;
        Ok(())
    }
}
