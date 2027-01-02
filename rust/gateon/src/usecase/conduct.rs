// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How clients have behaved: what an attack costs them, and who is turned
//! away for a while because they walked into a trap.
//!
//! It is in memory and holds so much and no more. Who is forgotten is as good
//! as somebody new.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use beerus::Result;
use gateon_proto::v1;

use super::control::Control;
use super::link::Who;
use crate::domain::audit;
use crate::domain::gossip::Deed;
use crate::domain::secret::random;

/// How many parts the table has, so that cores rarely wait for each other.
const PARTS: usize = 16;
/// The most clients each part knows: about 65,000 in all, in less than eight
/// megabytes.
const MOST: usize = 4096;

/// How many of them are listed when nobody says, and at the most.
const LISTED: (usize, usize) = (50, 1_000);

const HOUR: u64 = 3600;
/// After how long without another fault the ones before do not count.
const FORGIVEN: u64 = 24 * HOUR;
/// How long the first trap costs, the second, and so on.
const BANS: [u64; 4] = [HOUR / 4, HOUR, 6 * HOUR, 24 * HOUR];

/// What somebody did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A request that the firewall refused as an attack.
    Attack,
    /// A request, or a message, that is like none a client of its own sends.
    Oddity,
    /// A query that is not allowed.
    Query,
    /// A file that is not taken.
    Upload,
    /// It said to be a crawler that it is not.
    Impostor,
    /// It walked into a trap.
    Trap,
    /// Others say that it does harm.
    Opinion,
    /// The advisory worker found an attack.
    Advice,
    /// What was found about it belongs together.
    Incident,
    /// It tries credentials that are not right.
    Unusual,
    /// It did something at another gateway.
    Elsewhere,
}

impl Fault {
    const fn name(self) -> &'static str {
        match self {
            Self::Attack => "attack refused",
            Self::Oddity => "malformed request",
            Self::Query => "query not allowed",
            Self::Upload => "upload refused",
            Self::Impostor => "false crawler",
            Self::Trap => "trap",
            Self::Opinion => "reported by others",
            Self::Advice => "advisory finding",
            Self::Incident => "incident",
            Self::Unusual => "unusual behaviour",
            Self::Elsewhere => "reported by another gateway",
        }
    }
}

/// What is known of one client. Times are in seconds since the start.
#[derive(Clone, Copy, Debug, Default)]
struct Record {
    /// How much of a threat it was when it last did something, up to 100.
    threat: f64,
    /// How often it did.
    faults: u32,
    /// When it last did.
    at: u64,
    /// How many traps it has walked into.
    traps: u32,
    /// Until when it is turned away.
    until: u64,
    /// What it did last, the newest first.
    last: [Option<Fault>; 3],
}

impl Record {
    /// What is left of it. The more often somebody does it, the longer it
    /// takes.
    fn threat_at(&self, now: u64) -> f64 {
        #[expect(clippy::cast_precision_loss, reason = "a gateway does not run for so long")]
        let hours = now.saturating_sub(self.at) as f64 / HOUR as f64;
        (self.threat - hours / (1.0 + f64::from(self.faults) / 5.0)).max(0.0)
    }

    fn remember(&mut self, fault: Fault) {
        self.last.rotate_right(1);
        if let Some(newest) = self.last.first_mut() {
            *newest = Some(fault);
        }
    }

    fn is_forgiven(&self, now: u64) -> bool {
        now.saturating_sub(self.at) > FORGIVEN
    }

    /// Which of two is kept when there is no room for both: who is turned
    /// away the longer, or else is the greater threat.
    fn order(&self, other: &Self, now: u64) -> std::cmp::Ordering {
        let rest = |of: &Self| of.until.saturating_sub(now);
        rest(self).cmp(&rest(other)).then(self.threat_at(now).total_cmp(&other.threat_at(now)))
    }
}

/// How the clients have behaved.
#[derive(Debug)]
pub(super) struct Conduct {
    /// A secret of this process, once it is needed.
    secret: OnceLock<[u8; 32]>,
    start: Instant,
    /// How many are known: as long as nobody is, nobody is looked for.
    known: AtomicUsize,
    parts: [Mutex<HashMap<Who, Record>>; PARTS],
    /// What other gateways are told of them.
    pub(super) gossip: super::gossip::Gossip,
}

impl Default for Conduct {
    fn default() -> Self {
        let parts = std::array::from_fn(|_| Mutex::default());
        Self { secret: OnceLock::new(), start: Instant::now(), known: AtomicUsize::new(0), parts, gossip: <_>::default() }
    }
}

impl Conduct {
    fn now(&self) -> u64 {
        // Nobody did anything at the very beginning.
        self.start.elapsed().as_secs() + 1
    }

    fn of(&self, who: Who) -> Option<Record> {
        if self.known.load(Relaxed) == 0 {
            return None;
        }
        self.parts.get(who.part(PARTS))?.lock().unwrap_or_else(PoisonError::into_inner).get(&who).copied()
    }

    /// Somebody did something, and other gateways learn of it.
    fn change<T>(&self, who: Who, now: u64, how: impl FnOnce(&mut Record) -> T) -> Option<T> {
        let changed = self.record(who, now, |record| {
            record.faults = record.faults.saturating_add(1);
            record.at = now;
            how(record)
        });
        self.gossip.note(who, false);
        changed
    }

    /// Changes what is known of somebody, as it is now.
    fn record<T>(&self, who: Who, now: u64, how: impl FnOnce(&mut Record) -> T) -> Option<T> {
        let mut part = self.parts.get(who.part(PARTS))?.lock().unwrap_or_else(PoisonError::into_inner);
        if part.len() >= MOST && !part.contains_key(&who) {
            let before = part.len();
            make_room(&mut part, now);
            self.known.fetch_sub(before - part.len(), Relaxed);
        }
        let record = part.entry(who).or_insert_with(|| {
            self.known.fetch_add(1, Relaxed);
            Record::default()
        });
        if record.is_forgiven(now) {
            (record.faults, record.traps, record.last) = (0, 0, [None; 3]);
        }
        record.threat = record.threat_at(now);
        Some(how(record))
    }

    fn fault_at(&self, who: Who, (fault, points): (Fault, f64), now: u64) {
        self.change(who, now, |record| {
            record.remember(fault);
            let times = 1.0 + f64::from(record.faults).log2();
            record.threat = (record.threat + points * times).min(100.0);
        });
    }

    fn ban_at(&self, who: Who, now: u64) -> u64 {
        let banned = self.change(who, now, |record| {
            let step = usize::try_from(record.traps).unwrap_or(usize::MAX).min(BANS.len() - 1);
            let seconds = BANS.get(step).copied().unwrap_or(FORGIVEN);
            record.traps = record.traps.saturating_add(1);
            record.remember(Fault::Trap);
            record.threat = 100.0;
            record.until = record.until.max(now + seconds);
            seconds
        });
        banned.unwrap_or_default()
    }

    /// The `most` clients who are the greatest threat now.
    fn worst(&self, most: usize, now: u64) -> Vec<(Who, Record)> {
        let mut all = Vec::new();
        for part in &self.parts {
            let part = part.lock().unwrap_or_else(PoisonError::into_inner);
            let is_told = |record: &Record| record.until > now || record.threat_at(now) > 0.0;
            all.extend(part.iter().filter(|(_, record)| is_told(record)).map(|(who, record)| (*who, *record)));
            drop(part);
            all.sort_unstable_by(|(_, a), (_, b)| b.order(a, now));
            all.truncate(most);
        }
        all
    }

    /// What other gateways are told of somebody.
    pub(super) fn deed(&self, who: Who, is_forgiven: bool) -> Deed {
        let (now, record) = (self.now(), self.of(who).filter(|_| !is_forgiven).unwrap_or_default());
        let few = |n: u32| u16::try_from(n).unwrap_or(u16::MAX);
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "it is from 0 to 100")]
        let threat = record.threat_at(now).round() as u8;
        let rest = u32::try_from(record.until.saturating_sub(now)).unwrap_or(u32::MAX);
        Deed { client: who.ip(), is_forgiven, threat, rest, faults: few(record.faults), traps: few(record.traps) }
    }

    /// Learns what another gateway knows of somebody. What is worse counts;
    /// so it does not matter how often it is told.
    pub(super) fn learn(&self, deed: &Deed) {
        let (who, now) = (Who::address(deed.client), self.now());
        if deed.is_forgiven {
            self.gossip.settle(who);
            self.release(who);
            return;
        }
        if self.gossip.is_settled(who) {
            return;
        }
        self.record(who, now, |record| {
            let (threat, until) = (f64::from(deed.threat), now + u64::from(deed.rest).min(FORGIVEN));
            if threat <= record.threat.ceil() && (deed.rest == 0 || until <= record.until) {
                return;
            }
            (record.threat, record.until) = (record.threat.max(threat), record.until.max(until * u64::from(deed.rest > 0)));
            (record.faults, record.traps) = (record.faults.max(deed.faults.into()), record.traps.max(deed.traps.into()));
            record.at = now;
            record.remember(Fault::Elsewhere);
        });
    }

    /// Has others told of the greatest threats: one of them is new.
    pub(super) fn tell_all(&self) {
        self.worst(LISTED.1, self.now()).into_iter().for_each(|(who, _)| self.gossip.note(who, false));
    }

    fn release(&self, who: Who) -> bool {
        let Some(part) = self.parts.get(who.part(PARTS)) else { return false };
        let gone = part.lock().unwrap_or_else(PoisonError::into_inner).remove(&who);
        if gone.is_some() {
            self.known.fetch_sub(1, Relaxed);
        }
        gone.is_some_and(|record| record.until > self.now())
    }
}

/// Forgets whoever is no threat any more, and if that is not enough those who
/// matter the least.
fn make_room(part: &mut HashMap<Who, Record>, now: u64) {
    part.retain(|_, record| record.until > now || record.threat_at(now) > 0.0);
    if part.len() < MOST {
        return;
    }
    let mut all: Vec<(Who, Record)> = part.iter().map(|(who, record)| (*who, *record)).collect();
    let least = MOST / 8;
    all.select_nth_unstable_by(least, |(_, a), (_, b)| a.order(b, now));
    for (who, _) in all.iter().take(least) {
        part.remove(who);
    }
}

impl Control {
    /// A secret nobody else has. What is made with it is no good after the
    /// gateway was started again, or at another one.
    pub(super) fn own_secret(&self) -> Result<[u8; 32]> {
        if let Some(secret) = self.conduct.secret.get() {
            return Ok(*secret);
        }
        let secret = random()?;
        Ok(*self.conduct.secret.get_or_init(|| secret))
    }

    /// Somebody did what attackers do, which is worth so many points.
    pub fn fault(&self, ip: IpAddr, fault: Fault, points: f64) {
        if self.why_never_blocked(ip).is_none() {
            self.conduct.fault_at(Who::address(ip), (fault, points), self.conduct.now());
        }
    }

    /// The same for what is worth so many points and no more, however much
    /// somebody did before: that was counted already.
    pub(super) fn burden(&self, ip: IpAddr, fault: Fault, points: f64) {
        self.conduct.change(Who::address(ip), self.conduct.now(), |record| {
            record.remember(fault);
            record.threat = (record.threat + points).min(100.0);
        });
    }

    /// The clients that are trusted the least: `most` of them, or as many as
    /// is usual.
    pub fn reputations(&self, most: i32) -> v1::ListReputationsResponse {
        let most = usize::try_from(most).ok().filter(|most| *most > 0).map_or(LISTED.0, |most| most.min(LISTED.1));
        let (now, clock) = (self.conduct.now(), audit::now());
        let told = |(who, record): (Who, Record)| v1::Reputation {
            fingerprint: who.ip().to_string(),
            score: if record.until > now { 0.0 } else { 100.0 - record.threat_at(now) },
            last_event: audit::written(clock - i64::try_from(now.saturating_sub(record.at)).unwrap_or(0) * 1_000_000),
            violation_count: i32::try_from(record.faults).unwrap_or(i32::MAX),
            history: record.last.iter().flatten().map(|fault| fault.name().to_owned()).collect(),
        };
        v1::ListReputationsResponse { reputations: self.conduct.worst(most, now).into_iter().map(told).collect() }
    }

    /// Turns somebody away who walked into a trap, and says for how long.
    /// Nobody is who is never turned away.
    pub fn ban(&self, ip: IpAddr) -> Option<Duration> {
        let is_free = self.why_never_blocked(ip).is_some();
        (!is_free).then(|| Duration::from_secs(self.conduct.ban_at(Who::address(ip), self.conduct.now())))
    }

    /// Whether somebody is turned away for that.
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.conduct.of(Who::address(ip)).is_some_and(|record| record.until > self.conduct.now())
    }

    /// How much of a threat somebody is, from 0 to 100.
    pub fn threat(&self, ip: IpAddr) -> f64 {
        self.conduct.of(Who::address(ip)).map_or(0.0, |record| record.threat_at(self.conduct.now()))
    }

    /// Lets somebody back in, with nothing held against them.
    pub(super) fn forgive(&self, ip: IpAddr) -> bool {
        self.conduct.gossip.note(Who::address(ip), true);
        self.conduct.release(Who::address(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who(n: u32) -> Who {
        Who::address(IpAddr::V4(n.into()))
    }

    fn threat(conduct: &Conduct, n: u32, now: u64) -> f64 {
        conduct.of(who(n)).map_or(0.0, |record| record.threat_at(now))
    }

    #[test]
    fn what_somebody_did_counts_for_less_as_time_goes_by() {
        let conduct = Conduct::default();
        conduct.fault_at(who(1), (Fault::Attack, 10.0), 1);
        assert_eq!((threat(&conduct, 1, 1), threat(&conduct, 2, 1)), (10.0, 0.0));
        conduct.fault_at(who(1), (Fault::Attack, 10.0), 1);
        assert_eq!(threat(&conduct, 1, 1), 30.0, "the second time counts for more");
        assert_eq!(threat(&conduct, 1, 1 + 14 * HOUR), 20.0);
        conduct.fault_at(who(1), (Fault::Attack, 10.0), 2 + 24 * HOUR + 14 * HOUR);
        assert!(threat(&conduct, 1, 2 + 38 * HOUR) < 13.0, "what was forgiven is not held against anybody again");
        (0..9).for_each(|_| conduct.fault_at(who(1), (Fault::Attack, 50.0), 2 + 38 * HOUR));
        assert_eq!(threat(&conduct, 1, 2 + 38 * HOUR), 100.0);
    }

    #[test]
    fn every_trap_costs_more_than_the_one_before() {
        let conduct = Conduct::default();
        let bans: Vec<_> = (0..5).map(|_| conduct.ban_at(who(1), 1) / (HOUR / 4)).collect();
        assert_eq!(bans, [1, 4, 24, 96, 96]);
        assert_eq!(conduct.ban_at(who(1), 2 + FORGIVEN), HOUR / 4);
        assert!(conduct.release(who(1)) && !conduct.release(who(1)) && conduct.of(who(1)).is_none());
    }

    #[test]
    fn a_crowd_does_not_get_anybody_out_of_a_ban() {
        let conduct = Conduct::default();
        conduct.ban_at(who(0), 1);
        (1..150_000).for_each(|n| conduct.fault_at(who(n), (Fault::Attack, 50.0), 1));
        assert!(conduct.of(who(0)).is_some_and(|record| record.until > 1));
        let all = || conduct.parts.iter().map(|p| p.lock().unwrap_or_else(PoisonError::into_inner).len()).sum::<usize>();
        assert!(all() <= PARTS * MOST && all() == conduct.known.load(Relaxed), "{}", all());
    }

    #[test]
    fn who_is_trusted_the_least_is_listed_first() {
        let conduct = Conduct::default();
        conduct.fault_at(who(0x0a00_0001), (Fault::Oddity, 10.0), 1);
        conduct.fault_at(who(0x0a00_0002), (Fault::Attack, 50.0), 1);
        conduct.fault_at(who(0x0a00_0002), (Fault::Upload, 1.0), 1);
        conduct.ban_at(who(0x0a00_0003), 1);
        let all: Vec<_> = conduct.worst(9, 1).into_iter().map(|(who, record)| (who.ip().to_string(), record.last)).collect();
        let last = |[first, second]: [Option<Fault>; 2]| [first, second, None];
        assert_eq!(
            all,
            [
                ("10.0.0.3".to_owned(), last([Some(Fault::Trap), None])),
                ("10.0.0.2".to_owned(), last([Some(Fault::Upload), Some(Fault::Attack)])),
                ("10.0.0.1".to_owned(), last([Some(Fault::Oddity), None])),
            ]
        );
        assert_eq!(conduct.worst(1, 1).len(), 1);
        assert!(conduct.worst(9, 2 + FORGIVEN * 9).is_empty(), "nobody is a threat for ever");
        let ip = "2001:db8:1:2:3::5".parse().map(|ip| Who::address(ip).ip().to_string());
        assert_eq!(ip.as_deref(), Ok("2001:db8:1:2::"));
    }
}
