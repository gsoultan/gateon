// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What gateways tell each other of clients: whom they trust less, whom they
//! turn away, and whom an operator let in again.
//!
//! Who can say such a thing decides who is served. So nothing counts that was
//! not encrypted with the key that comes from the password all of them have.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::hmac;
use beerus::{Error, Result};
use gateon_proto::v1::HaConfig;

use super::election::is_password;
use super::fail::invalid;
use super::target::split;

/// The port where nobody says another.
const PORT: u16 = 7946;
/// The most gateways that hear from each other.
pub const MEMBERS: usize = 32;
/// The largest packet. More would be sent in pieces, of which one is lost
/// more often.
pub const PACKET: usize = 1_232;
const MARK: [u8; 4] = *b"gwg1";
/// How much a deed takes, and an address of another gateway.
const DEED: usize = 16 + 1 + 1 + 4 + 2 + 2;
const PLACE: usize = 18;
/// The longest name of a gateway.
const NAME: usize = 64;
/// How many others one packet names.
const NAMED: usize = 8;
/// How many deeds are in one packet, whatever else is.
pub const DEEDS: usize = (PACKET - NONCE_LEN - 16 - 4 - 16 - 2 - NAME - NAMED * PLACE) / DEED;
/// How far clocks may be apart, in microseconds.
const APART: i64 = 10_000_000;

/// How gateways reach each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    /// The address to listen at, if one is named.
    pub at: Option<IpAddr>,
    /// The port.
    pub port: u16,
    /// Where others are, as they were named: a name can lead elsewhere later.
    pub peers: Vec<String>,
    /// The interface whose address is taken when none is named.
    pub interface: String,
}

/// Where a peer is, with its port.
fn peer(text: &str, port: u16) -> Option<String> {
    let bare: Option<Ipv6Addr> = text.parse().ok();
    if let Some(ip) = bare {
        return Some(format!("[{ip}]:{port}"));
    }
    let (host, named) = split(text)?;
    let is_name =
        !host.is_empty() && host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b));
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_owned() };
    is_name.then(|| format!("{host}:{}", named.unwrap_or(port)))
}

impl Terms {
    /// What the settings say; none when nothing is exchanged.
    ///
    /// # Errors
    /// What in them is wrong.
    pub fn of(config: &HaConfig) -> Result<Option<Self>> {
        if !config.enabled || !config.enable_gossip {
            return Ok(None);
        }
        is_password(&config.auth_pass)?;
        let port = match config.gossip_bind_port {
            0 => PORT,
            port => u16::try_from(port).map_err(|_| invalid(format!("ha.gossip_bind_port is {port}, which is no port")))?,
        };
        let at = Some(config.gossip_bind_addr.trim()).filter(|at| !at.is_empty());
        let at = at
            .map(|at| at.parse().map_err(|_| invalid(format!("ha.gossip_bind_addr {at:?} is not an IP address"))))
            .transpose()?;
        let refused = |text: &str| invalid(format!("ha.gossip_peers: {text:?} is not a host such as 10.0.0.2 or gateway-2:7946"));
        let named = config.gossip_peers.iter().map(|text| text.trim()).filter(|text| !text.is_empty());
        let peers = named.map(|text| peer(text, port).ok_or_else(|| refused(text))).collect::<Result<Vec<_>>>()?;
        if peers.len() > MEMBERS {
            return Err(invalid(format!("ha.gossip_peers: name up to {MEMBERS}; they tell each other of the rest")));
        }
        Ok(Some(Self { at, port, peers, interface: config.interface.trim().to_owned() }))
    }
}

/// What one gateway knows of a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deed {
    /// The client.
    pub client: IpAddr,
    /// Whether it was let in again, with nothing held against it.
    pub is_forgiven: bool,
    /// How much of a threat it is, from 0 to 100.
    pub threat: u8,
    /// For how many seconds more it is turned away.
    pub rest: u32,
    /// How often it did something.
    pub faults: u16,
    /// How many traps it walked into.
    pub traps: u16,
}

/// What one packet says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Letter {
    /// Who says it, for as long as it runs.
    pub sender: u64,
    /// When, in microseconds since 1970.
    pub at: i64,
    /// What it is called.
    pub name: String,
    /// Where others are.
    pub members: Vec<SocketAddr>,
    /// What it knows of clients.
    pub deeds: Vec<Deed>,
}

fn bits(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
}

/// What is read from a packet, piece by piece.
struct Pieces<'a>(&'a [u8]);

impl Pieces<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take().map(|[byte]| byte)
    }

    fn short(&mut self) -> Option<u16> {
        self.take().map(u16::from_be_bytes)
    }

    fn ip(&mut self) -> Option<IpAddr> {
        self.take().map(|bits: [u8; 16]| IpAddr::from(bits).to_canonical())
    }

    fn deed(&mut self) -> Option<Deed> {
        Some(Deed {
            client: self.ip()?,
            is_forgiven: self.byte()? == 1,
            threat: self.byte()?.min(100),
            rest: self.take().map(u32::from_be_bytes)?,
            faults: self.short()?,
            traps: self.short()?,
        })
    }
}

impl Letter {
    fn write(&self) -> Vec<u8> {
        let mut out = MARK.to_vec();
        out.extend(self.sender.to_be_bytes());
        out.extend(self.at.to_be_bytes());
        let name: Vec<u8> = self.name.bytes().take(NAME).collect();
        let members: Vec<_> = self.members.iter().take(NAMED).collect();
        out.extend([name.len(), members.len()].map(|n| u8::try_from(n).unwrap_or_default()));
        out.extend(name);
        for at in members {
            out.extend(bits(at.ip()));
            out.extend(at.port().to_be_bytes());
        }
        for deed in self.deeds.iter().take(DEEDS) {
            out.extend(bits(deed.client));
            out.extend([u8::from(deed.is_forgiven), deed.threat]);
            out.extend(deed.rest.to_be_bytes());
            out.extend(deed.faults.to_be_bytes());
            out.extend(deed.traps.to_be_bytes());
        }
        out
    }

    fn read(text: &[u8]) -> Option<Self> {
        let mut pieces = Pieces(text.strip_prefix(&MARK)?);
        let (sender, at) = (u64::from_be_bytes(pieces.take()?), i64::from_be_bytes(pieces.take()?));
        let (name, members) = (pieces.byte()?, pieces.byte()?);
        let (name, rest) = pieces.0.split_at_checked(name.into())?;
        pieces.0 = rest;
        // It is written in the log, and shown.
        let name = String::from_utf8_lossy(name).chars().filter(|c| !c.is_control()).collect();
        let members = (0..members).map(|_| Some(SocketAddr::new(pieces.ip()?, pieces.short()?))).collect::<Option<_>>()?;
        let mut deeds = Vec::new();
        while !pieces.0.is_empty() {
            deeds.push(pieces.deed()?);
        }
        Some(Self { sender, at, name, members, deeds })
    }
}

/// What letters are closed and opened with.
pub struct Seal(RandomizedNonceKey);

impl std::fmt::Debug for Seal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Seal")
    }
}

impl Seal {
    /// The one that comes from this password.
    ///
    /// # Errors
    /// When the cipher refuses the key.
    pub fn of(password: &str) -> Result<Self> {
        // The shared address has another, though the password is the same.
        let key = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, b"gateon gossip"), password.as_bytes());
        let key = RandomizedNonceKey::new(&AES_256_GCM, key.as_ref());
        key.map(Self).map_err(|_| Error::internal_msg("the cipher refused its key"))
    }

    /// The letter as a packet.
    ///
    /// # Errors
    /// When the system gives no randomness.
    pub fn close(&self, letter: &Letter) -> Result<Vec<u8>> {
        let mut body = letter.write();
        let nonce = self.0.seal_in_place_append_tag(Aad::empty(), &mut body);
        let nonce = nonce.map_err(|_| Error::internal_msg("what another gateway is told could not be encrypted"))?;
        let mut out = nonce.as_ref().to_vec();
        out.append(&mut body);
        Ok(out)
    }

    /// The letter in a packet, unless somebody else wrote it, or it was
    /// written at another time; then whether it is the time.
    ///
    /// # Errors
    /// Whether only the time is wrong.
    pub fn open(&self, packet: &[u8], now: i64) -> Result<Letter, bool> {
        let (nonce, body) = packet.split_first_chunk::<NONCE_LEN>().ok_or(false)?;
        let mut body = body.to_vec();
        let text = self.0.open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), &mut body).map_err(|_| false)?;
        let letter = Letter::read(text).ok_or(false)?;
        if now.saturating_sub(letter.at).saturating_abs() > APART { Err(true) } else { Ok(letter) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "correct horse battery";

    fn letter(members: usize, deeds: usize) -> Letter {
        let deed = |n: usize| Deed {
            client: if n.is_multiple_of(2) { [192, 0, 2, 7].into() } else { Ipv6Addr::LOCALHOST.into() },
            is_forgiven: n == 3,
            threat: 80,
            rest: 900,
            faults: 12,
            traps: 1,
        };
        let member = |n: usize| SocketAddr::from(([10, 0, 0, 1], u16::try_from(n).unwrap_or(0)));
        Letter {
            sender: 7,
            at: 1_000,
            name: "gateway-1".into(),
            members: (0..members).map(member).collect(),
            deeds: (0..deeds).map(deed).collect(),
        }
    }

    #[test]
    fn a_letter_is_read_as_it_was_written_and_fits_in_a_packet() -> Result<()> {
        let seal = Seal::of(PASS)?;
        for letter in [letter(0, 0), letter(3, 5)] {
            assert_eq!(seal.open(&seal.close(&letter)?, 1_000), Ok(letter));
        }
        let most = Letter { name: "x".repeat(99), ..letter(99, 999) };
        let packet = seal.close(&most)?;
        assert!(packet.len() <= PACKET && packet.len() > PACKET - DEED, "{}", packet.len());
        let read = seal.open(&packet, 1_000).map(|read| (read.name.len(), read.members.len(), read.deeds.len()));
        assert_eq!(read, Ok((NAME, NAMED, DEEDS)));
        const { assert!(DEEDS > 30) };
        // A name is written in the log, and is one line there.
        let named = Letter { name: "a\n\u{1b}[2Jb".into(), ..letter(0, 0) };
        assert_eq!(seal.open(&seal.close(&named)?, 1_000).map(|read| read.name), Ok("a[2Jb".to_owned()));
        Ok(())
    }

    #[test]
    fn nobody_else_can_say_who_is_turned_away() -> Result<()> {
        let (seal, now) = (Seal::of(PASS)?, 1_000);
        let packet = seal.close(&letter(1, 2))?;
        assert_eq!(Seal::of("another password")?.open(&packet, now), Err(false));
        assert_eq!((seal.open(&packet, now + APART + 1), seal.open(&packet, now - APART - 1)), (Err(true), Err(true)));
        for at in 0..packet.len() {
            let mut changed = packet.clone();
            changed.iter_mut().skip(at).take(1).for_each(|byte| *byte ^= 1);
            assert_eq!(seal.open(&changed, now), Err(false), "{at}");
            assert_eq!(packet.get(..at).map(|short| seal.open(short, now)), Some(Err(false)));
        }
        assert!(!format!("{seal:?}").contains("correct"));
        let text = letter(2, 2).write();
        (0..text.len()).for_each(|at| drop(text.get(..at).and_then(Letter::read)));
        Ok(())
    }

    #[test]
    fn a_peer_is_a_host_with_or_without_a_port() {
        for (text, wanted) in [
            ("10.0.0.2", Some("10.0.0.2:7946")),
            ("gateway-2:7000", Some("gateway-2:7000")),
            ("fd00::2", Some("[fd00::2]:7946")),
            ("[fd00::2]:7000", Some("[fd00::2]:7000")),
            ("http://gateway-2", None),
            ("gateway 2", None),
            ("", None),
        ] {
            assert_eq!(peer(text, 7946).as_deref(), wanted, "{text}");
        }
        let config = || HaConfig { enabled: true, enable_gossip: true, auth_pass: PASS.into(), ..<_>::default() };
        assert!(Terms::of(&config()).is_ok_and(|terms| terms.is_some_and(|terms| terms.port == PORT && terms.at.is_none())));
        assert_eq!(Terms::of(&HaConfig { enable_gossip: false, ..config() }).ok(), Some(None));
        assert!(Terms::of(&HaConfig { auth_pass: "short".into(), ..config() }).is_err());
        assert!(Terms::of(&HaConfig { gossip_bind_port: 65_536, ..config() }).is_err());
        assert!(Terms::of(&HaConfig { gossip_bind_addr: "eth0".into(), ..config() }).is_err());
        assert!(Terms::of(&HaConfig { gossip_peers: vec!["a b".into()], ..config() }).is_err());
    }
}
