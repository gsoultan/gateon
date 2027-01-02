// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which of several gateways holds the addresses they share.
//!
//! It goes as in VRRP: who holds them says so again and again, and when that
//! has not been heard three times the next one takes over. What is heard
//! counts only with a proof that it was made with the password all of them
//! have: otherwise one packet would take the addresses from whoever holds
//! them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use beerus::Result;
use gateon_proto::v1::HaConfig;

use super::fail::invalid;

/// How a word begins. What another version says differently begins otherwise.
const MARK: [u8; 4] = *b"gwh1";
/// Mark, router, priority, sender, moment.
const BODY: usize = 4 + 1 + 1 + 8 + 8;
/// A word with its proof.
pub const WORD: usize = BODY + 32;
/// How far clocks may be apart, in microseconds. Who recorded a word cannot
/// use it later.
const APART: i64 = 10_000_000;
/// How many senders are told apart. Only who has the password is one.
const SENDERS: usize = 64;
/// The shortest password: whoever hears a word can try passwords on it.
const PASSWORD: usize = 16;

/// What a gateway has to know to take part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    /// The network interface the addresses are on.
    pub interface: String,
    /// Which election it is: others can be held on the same network.
    pub router: u8,
    /// Who has the most holds the addresses.
    pub priority: u8,
    /// The addresses, and how many bits of each are its network's.
    pub addresses: Vec<(IpAddr, u8)>,
    /// How often the holder says so.
    pub every: Duration,
}

/// An address such as `192.168.1.100/24`; one without a length is alone.
fn address(text: &str) -> Option<(IpAddr, u8)> {
    let (ip, length) = text.split_once('/').map_or((text, None), |(ip, length)| (ip, Some(length)));
    let ip: IpAddr = ip.parse().ok()?;
    let most = if ip.is_ipv4() { 32 } else { 128 };
    let length = length.map_or(Some(most), |length| length.parse().ok().filter(|length| (1..=most).contains(length)))?;
    let is_odd = ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.to_canonical() != ip;
    (!is_odd).then_some((ip, length))
}

/// Whether Linux could give an interface this name.
fn is_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
        && !["-", "."].iter().any(|start| name.starts_with(start))
}

impl Terms {
    /// What the settings say; none when nothing is shared.
    ///
    /// # Errors
    /// What in them is wrong.
    pub fn of(config: &HaConfig, own: (Option<&str>, Option<u8>)) -> Result<Option<Self>> {
        if !config.enabled || (config.virtual_ips.is_empty() && config.enable_gossip) {
            return Ok(None);
        }
        let interface = own.0.unwrap_or(config.interface.trim());
        if !is_interface(interface) {
            return Err(invalid(format!("ha.interface {interface:?} is not the name of a network interface, such as eth0")));
        }
        let number = |name: &str, value: i32, usual: u8| match value {
            0 => Ok(usual),
            _ => u8::try_from(value).map_err(|_| invalid(format!("ha.{name} is {value}; it has to be from 1 to 255"))),
        };
        let every = match config.advert_int {
            0 => 1,
            n => u64::try_from(n)
                .ok()
                .filter(|n| *n <= 60)
                .ok_or_else(|| invalid("ha.advert_int has to be from 1 to 60 seconds"))?,
        };
        let refused = |text: &String| invalid(format!("ha.virtual_ips: {text:?} is not an address such as 192.168.1.100/24"));
        let read = |text: &String| address(text.trim()).ok_or_else(|| refused(text));
        let addresses = config.virtual_ips.iter().map(read).collect::<Result<Vec<_>>>()?;
        if addresses.is_empty() || addresses.len() > 32 {
            return Err(invalid("ha.virtual_ips: name the addresses the gateways share, up to 32 of them"));
        }
        is_password(&config.auth_pass)?;
        Ok(Some(Self {
            interface: interface.to_owned(),
            router: number("virtual_router_id", config.virtual_router_id, 51)?,
            priority: own.1.map_or_else(|| number("priority", config.priority, 100), Ok)?,
            addresses,
            every: Duration::from_secs(every),
        }))
    }

    /// How long nobody has to be heard before this gateway takes over. Who
    /// has less priority lets others go first.
    fn patience(&self) -> Duration {
        self.every * 3 + self.every * (256 - u32::from(self.priority)) / 256
    }

    /// For how many seconds the system may keep the addresses without being
    /// asked again. They are gone from a gateway that has died before
    /// another takes them.
    pub fn lease(&self) -> u32 {
        u32::try_from(self.every.as_secs() * 3).unwrap_or(u32::MAX)
    }
}

/// Checks the password that gateways know each other by.
///
/// # Errors
/// When it can be guessed.
pub fn is_password(password: &str) -> Result<()> {
    if password.trim().len() < PASSWORD {
        return Err(invalid(format!(
            "ha.auth_pass: the gateways know each other by this password alone, and it needs {PASSWORD} characters or more"
        )));
    }
    Ok(())
}

/// What the holder of the addresses says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Word {
    /// In which election.
    pub router: u8,
    /// Its priority; 0 when it gives them up.
    pub priority: u8,
    /// Who it is, for as long as it runs.
    pub sender: u64,
    /// When it was said, in microseconds since 1970.
    pub at: i64,
}

fn key(password: &str) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, format!("gateon shared address\n{password}").as_bytes())
}

/// Why a word does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Doubt {
    /// Who said it does not know the password.
    Stranger,
    /// It is from another time, or a clock is wrong.
    Time,
}

impl Word {
    /// The word as it is sent.
    pub fn seal(&self, password: &str) -> Vec<u8> {
        let mut out = MARK.to_vec();
        out.extend([self.router, self.priority]);
        out.extend(self.sender.to_be_bytes());
        out.extend(self.at.to_be_bytes());
        let proof = hmac::sign(&key(password), &out);
        out.extend_from_slice(proof.as_ref());
        out
    }

    /// The word in a packet.
    ///
    /// # Errors
    /// Why it does not count.
    pub fn open(packet: &[u8], password: &str, now: i64) -> Result<Self, Doubt> {
        let (body, proof) = packet.split_at_checked(BODY).ok_or(Doubt::Stranger)?;
        hmac::verify(&key(password), body, proof).map_err(|_| Doubt::Stranger)?;
        let rest = body.strip_prefix(&MARK).ok_or(Doubt::Stranger)?;
        let ([router, priority], rest) = rest.split_first_chunk().ok_or(Doubt::Stranger)?;
        let (sender, rest) = rest.split_first_chunk().ok_or(Doubt::Stranger)?;
        let (at, _) = rest.split_first_chunk().ok_or(Doubt::Stranger)?;
        let word =
            Self { router: *router, priority: *priority, sender: u64::from_be_bytes(*sender), at: i64::from_be_bytes(*at) };
        if now.saturating_sub(word.at).saturating_abs() > APART { Err(Doubt::Time) } else { Ok(word) }
    }
}

/// How the election stands for one gateway.
#[derive(Debug)]
pub struct Election {
    /// Who it is.
    me: u64,
    is_holder: bool,
    /// When it takes over, if it hears nothing until then.
    due: Instant,
    /// Who holds the addresses, as far as it knows.
    holder: Option<u64>,
    /// When it last said that it holds them.
    said: Option<Instant>,
    /// The newest word of each: the same one never counts twice.
    heard: HashMap<u64, i64>,
}

impl Election {
    /// One that begins. Whoever holds the addresses has time to say so.
    pub fn new(me: u64, terms: &Terms, now: Instant) -> Self {
        Self { me, is_holder: false, due: now + terms.patience(), holder: None, said: None, heard: HashMap::new() }
    }

    /// Whether this gateway holds the addresses.
    pub fn is_holder(&self) -> bool {
        self.is_holder
    }

    /// Somebody said something. Whether this gateway has to give the
    /// addresses up for it.
    pub fn hear(&mut self, word: &Word, terms: &Terms, now: Instant) -> bool {
        if word.router != terms.router || word.sender == self.me {
            return false;
        }
        if self.heard.get(&word.sender).is_some_and(|last| word.at <= *last) {
            return false;
        }
        if self.heard.len() >= SENDERS {
            self.heard.clear();
        }
        self.heard.insert(word.sender, word.at);
        if word.priority == 0 {
            if self.holder == Some(word.sender) && !self.is_holder {
                // Nobody has to wait for it. Others may be quicker.
                self.holder = None;
                self.due = now + terms.patience().saturating_sub(terms.every * 3);
            }
            return false;
        }
        // Two with one priority do not take from each other what one of them
        // has; only if both have it, one of them has to go.
        let is_above = match word.priority.cmp(&terms.priority) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => !self.is_holder || word.sender > self.me,
            std::cmp::Ordering::Less => false,
        };
        if !is_above {
            return false;
        }
        (self.holder, self.due) = (Some(word.sender), now + terms.patience());
        std::mem::take(&mut self.is_holder)
    }

    /// Whether it is time to take the addresses.
    pub fn is_due(&self, now: Instant) -> bool {
        !self.is_holder && now >= self.due
    }

    /// Whether that went well. If not, it is tried again later, and meanwhile
    /// nothing is said: somebody else may be able to.
    pub fn took(&mut self, went_well: bool, terms: &Terms, now: Instant) {
        self.is_holder = went_well;
        self.said = None;
        if went_well {
            self.holder = Some(self.me);
        } else {
            self.due = now + terms.every;
        }
    }

    /// Whether it is time to say again who holds them.
    pub fn must_speak(&mut self, terms: &Terms, now: Instant) -> bool {
        let is_time = self.is_holder && self.said.is_none_or(|said| now.duration_since(said) >= terms.every);
        if is_time {
            self.said = Some(now);
        }
        is_time
    }

    /// What it says: that it holds them, or with `is_last` that it does not
    /// any more.
    pub fn word(&self, terms: &Terms, at: i64, is_last: bool) -> Word {
        Word { router: terms.router, priority: if is_last { 0 } else { terms.priority }, sender: self.me, at }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "correct horse battery";
    const SECOND: Duration = Duration::from_secs(1);

    fn config() -> HaConfig {
        HaConfig {
            enabled: true,
            interface: "eth0".into(),
            virtual_ips: vec!["192.0.2.1/24".into(), "2001:db8::1".into()],
            auth_pass: PASS.into(),
            ..HaConfig::default()
        }
    }

    fn terms(priority: u8) -> Result<Terms> {
        let of = Terms::of(&config(), (None, Some(priority)))?;
        of.ok_or_else(|| beerus::Error::internal_msg("nothing is shared"))
    }

    /// Some gateways that hear each other, and the time.
    struct Lan {
        all: Vec<(Election, Terms, bool)>,
        now: Instant,
        at: i64,
    }

    impl Lan {
        fn new(priorities: &[u8]) -> Result<Self> {
            let now = Instant::now();
            let gateway = |(n, priority): (u64, &u8)| terms(*priority).map(|terms| (Election::new(n, &terms, now), terms, true));
            Ok(Self { all: (1..).zip(priorities).map(gateway).collect::<Result<_>>()?, now, at: 0 })
        }

        /// So many tenths of a second go by. Who is off neither hears nor
        /// says anything.
        fn wait(&mut self, tenths: u32) {
            for _ in 0..tenths {
                (self.now, self.at) = (self.now + SECOND / 10, self.at + 100_000);
                for n in 0..self.all.len() {
                    let Some((election, terms, true)) = self.all.get_mut(n) else { continue };
                    if election.is_due(self.now) {
                        election.took(true, terms, self.now);
                    }
                    let word = election.must_speak(terms, self.now).then(|| election.word(terms, self.at, false));
                    word.iter().for_each(|word| self.tell(word));
                }
            }
        }

        fn tell(&mut self, word: &Word) {
            for (election, terms, _) in self.all.iter_mut().filter(|(.., is_on)| *is_on) {
                election.hear(word, terms, self.now);
            }
        }

        fn switch(&mut self, n: usize, is_on: bool) {
            for (election, terms, is) in self.all.iter_mut().skip(n).take(1) {
                // Who is started again is somebody new.
                (*election, *is) = (Election::new(election.me, terms, self.now), is_on);
            }
        }

        fn holders(&self) -> Vec<u64> {
            self.all
                .iter()
                .filter(|(election, _, is_on)| *is_on && election.is_holder())
                .map(|(election, ..)| election.me)
                .collect()
        }
    }

    #[test]
    fn there_is_always_one_and_never_two_for_long() -> Result<()> {
        let mut lan = Lan::new(&[100, 150, 100])?;
        lan.wait(29);
        assert!(lan.holders().is_empty(), "whoever holds them has time to say so");
        lan.wait(15);
        assert_eq!(lan.holders(), [2]);
        lan.switch(1, false);
        lan.wait(26);
        assert!(lan.holders().is_empty());
        lan.wait(20);
        let [other] = lan.holders()[..] else { return Err(beerus::Error::internal_msg("not one")) };
        assert!(other != 2);
        // Who is back and has more takes them again; two with the same do not
        // take from each other.
        lan.switch(1, true);
        lan.wait(50);
        assert_eq!(lan.holders(), [2]);
        let mut pair = Lan::new(&[100, 100])?;
        pair.switch(1, false);
        pair.wait(50);
        pair.switch(1, true);
        pair.wait(100);
        assert_eq!(pair.holders(), [1]);
        // They did not hear each other for a while, and both took them.
        pair.all.iter_mut().for_each(|(election, terms, _)| election.took(true, terms, pair.now));
        pair.wait(11);
        assert_eq!(pair.holders(), [2]);
        Ok(())
    }

    #[test]
    fn nobody_waits_for_one_that_gives_them_up() -> Result<()> {
        let mut lan = Lan::new(&[200, 100])?;
        lan.wait(50);
        assert_eq!(lan.holders(), [1]);
        let word = lan.all.first().map(|(election, terms, _)| election.word(terms, lan.at + 1, true));
        lan.switch(0, false);
        word.iter().for_each(|word| lan.tell(word));
        lan.wait(8);
        assert_eq!(lan.holders(), [2]);
        Ok(())
    }

    #[test]
    fn who_cannot_take_them_keeps_silent() -> Result<()> {
        let (terms, now) = (terms(100)?, Instant::now());
        let mut election = Election::new(1, &terms, now);
        let later = now + SECOND * 5;
        assert!(election.is_due(later));
        election.took(false, &terms, later);
        assert!(!election.is_holder() && !election.must_speak(&terms, later) && !election.is_due(later));
        assert!(election.is_due(later + SECOND));
        Ok(())
    }

    #[test]
    fn what_was_recorded_or_made_up_does_not_count() -> Result<()> {
        let (terms, now) = (terms(100)?, Instant::now());
        let word = Word { router: 51, priority: 255, sender: 7, at: 1_000 };
        let packet = word.seal(PASS);
        assert_eq!((packet.len(), Word::open(&packet, PASS, 1_000)), (WORD, Ok(word)));
        assert_eq!(Word::open(&packet, "another password", 1_000), Err(Doubt::Stranger));
        assert_eq!(Word::open(&packet, PASS, 1_001 + APART), Err(Doubt::Time));
        assert_eq!(Word::open(&packet, PASS, 999 - APART), Err(Doubt::Time));
        for at in 0..WORD {
            let mut changed = packet.clone();
            changed.iter_mut().skip(at).take(1).for_each(|byte| *byte ^= 1);
            assert_eq!(Word::open(&changed, PASS, 1_000), Err(Doubt::Stranger), "{at}");
            assert!(packet.get(..at).is_some_and(|short| Word::open(short, PASS, 1_000).is_err()));
        }
        let mut election = Election::new(1, &terms, now);
        election.took(true, &terms, now);
        assert!(election.hear(&word, &terms, now), "it has more");
        election.took(true, &terms, now);
        assert!(!election.hear(&word, &terms, now), "it was heard before");
        assert!(!election.hear(&Word { router: 52, at: 2_000, ..word }, &terms, now), "it is about others");
        assert!(!election.hear(&Word { sender: 1, at: 2_000, ..word }, &terms, now), "it is its own");
        Ok(())
    }

    #[test]
    fn what_could_not_work_is_refused() -> Result<()> {
        let good = terms(7)?;
        assert_eq!(good.addresses, [([192, 0, 2, 1].into(), 24), ("2001:db8::1".parse().map_err(beerus::Error::internal)?, 128)]);
        assert_eq!((good.router, good.priority, good.every, good.lease()), (51, 7, SECOND, 3));
        let of = |change: fn(&mut HaConfig)| {
            let mut config = config();
            change(&mut config);
            Terms::of(&config, (None, None))
        };
        assert_eq!(of(|c| c.enabled = false)?, None);
        assert_eq!(of(|c| (c.virtual_ips, c.enable_gossip, c.interface) = (vec![], true, String::new()))?, None);
        for change in [
            (|c| c.interface = "eth0 dev".into()) as fn(&mut HaConfig),
            |c| c.interface = "../eth0".into(),
            |c| c.interface = String::new(),
            |c| c.virtual_ips = vec![],
            |c| c.virtual_ips = vec!["192.0.2.1/33".into()],
            |c| c.virtual_ips = vec!["127.0.0.1".into()],
            |c| c.virtual_ips = vec!["::ffff:192.0.2.1".into()],
            |c| c.virtual_ips = vec!["192.0.2.1/24 dev eth1".into()],
            |c| c.priority = 256,
            |c| c.virtual_router_id = -1,
            |c| c.advert_int = 61,
            |c| c.auth_pass = "short".into(),
        ] {
            assert!(of(change).is_err());
        }
        Ok(())
    }
}
