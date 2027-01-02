// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Client addresses, and the networks they are counted by.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The network one customer of an access provider usually has: what a sign-in
/// is remembered and locked out by.
pub fn neighbourhood(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(ip) => format!("{}/24", Ipv4Addr::from(u32::from(ip) & 0xffff_ff00)),
        IpAddr::V6(ip) => format!("{}/64", half(ip)),
    }
}

/// What one client can hold: an IPv4 address, or an IPv6 /64, since a client
/// picks the rest itself.
pub fn client(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(half(ip)),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Whether only somebody in the same network can have it, or behind the same
/// provider.
pub fn is_inside(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let is_of_a_provider = ip.to_bits() & 0xffc0_0000 == 0x6440_0000;
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || is_of_a_provider
        }
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_loopback(),
    }
}

fn half(ip: Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(ip) & !u128::from(u64::MAX))
}

/// A network such as `10.0.0.0/8`, or one address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    base: IpAddr,
    bits: u8,
}

impl Network {
    /// Reads `address` or `address/bits`.
    pub fn parse(text: &str) -> Option<Self> {
        let (address, bits) = match text.trim().split_once('/') {
            Some((address, bits)) => (address, Some(bits.parse().ok()?)),
            None => (text.trim(), None),
        };
        let base: IpAddr = address.parse().ok()?;
        let most = if base.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(most);
        (bits <= most).then_some(Self { base, bits })
    }

    /// Whether every address of its family is in it.
    pub fn is_everyone(&self) -> bool {
        self.bits == 0
    }

    /// Its first address and its last, in the one space that has those of both
    /// families.
    pub fn span(&self) -> (u128, u128) {
        let (base, bits) = match self.base {
            IpAddr::V4(ip) => (ip.to_ipv6_mapped().to_bits(), 96 + u32::from(self.bits)),
            IpAddr::V6(ip) => (ip.to_bits(), u32::from(self.bits)),
        };
        let rest = u128::MAX.checked_shr(bits).unwrap_or(0);
        (base & !rest, base | rest)
    }

    /// How many bits of an address it leaves open, and whether it has those
    /// of version 4.
    pub fn open_bits(&self) -> (u8, bool) {
        let is_v4 = self.base.is_ipv4();
        (if is_v4 { 32 } else { 128 } - self.bits, is_v4)
    }

    /// Whether `ip` is in it.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.base, ip.to_canonical()) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => {
                (u32::from(base) ^ u32::from(ip)).checked_shr(32 - u32::from(self.bits)).unwrap_or(0) == 0
            }
            (IpAddr::V6(base), IpAddr::V6(ip)) => {
                (u128::from(base) ^ u128::from(ip)).checked_shr(128 - u32::from(self.bits)).unwrap_or(0) == 0
            }
            _ => false,
        }
    }
}

/// The client behind the proxies that are trusted to name it.
///
/// Each proxy appends the address it was called from, so the list is read
/// from the right and stops at the first address no trusted proxy has: what
/// stands to the left of it is the client's own claim. A hop that is not an
/// address ends the search too, at the last one that was.
pub fn forwarded(peer: IpAddr, hops: Option<&str>, trusted: &[Network]) -> IpAddr {
    let is_trusted = |ip: IpAddr| trusted.iter().any(|n| n.contains(ip));
    let mut client = peer.to_canonical();
    let mut hops = hops.unwrap_or_default().rsplit(',');
    while is_trusted(client) {
        let Some(hop) = hops.next().and_then(|hop| hop.trim().parse::<IpAddr>().ok()) else { break };
        client = hop.to_canonical();
    }
    client
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    #[test]
    fn networks_hold_their_addresses() {
        for (network, inside, outside) in [
            ("10.0.0.0/8", "10.255.0.1", "11.0.0.1"),
            ("192.0.2.7", "192.0.2.7", "192.0.2.8"),
            ("0.0.0.0/0", "203.0.113.9", "::1"),
            ("2001:db8::/32", "2001:db8:1::1", "2001:db9::1"),
            ("::/0", "2001:db8::1", "10.0.0.1"),
            ("10.0.0.0/8", "::ffff:10.1.2.3", "::ffff:11.1.2.3"),
        ] {
            let network = Network::parse(network);
            assert!(network.is_some_and(|n| n.contains(ip(inside)) && !n.contains(ip(outside))), "{network:?}");
        }
        for text in ["", "10.0.0.0/33", "::/129", "ten/8", "10.0.0.0/"] {
            assert_eq!(Network::parse(text), None, "{text}");
        }
    }

    #[test]
    fn a_client_cannot_name_itself() {
        let trusted = [Network::parse("10.0.0.0/8"), Network::parse("127.0.0.1")].into_iter().flatten().collect::<Vec<_>>();
        for (peer, hops, client) in [
            ("203.0.113.9", Some("127.0.0.1"), "203.0.113.9"),
            ("10.0.0.1", Some("1.1.1.1, 198.51.100.7"), "198.51.100.7"),
            ("10.0.0.1", Some("198.51.100.7, 10.0.0.2"), "198.51.100.7"),
            ("10.0.0.1", Some("198.51.100.7, junk"), "10.0.0.1"),
            ("10.0.0.1", None, "10.0.0.1"),
            ("::ffff:127.0.0.1", Some("2001:db8::9"), "2001:db8::9"),
        ] {
            assert_eq!(forwarded(ip(peer), hops, &trusted), ip(client), "{peer} {hops:?}");
        }
    }

    #[test]
    fn clients_are_counted_by_what_they_can_hold() {
        assert_eq!(client(ip("2001:db8:0:1:ffff::1")), ip("2001:db8:0:1::"));
        assert_eq!(client(ip("192.0.2.77")), ip("192.0.2.77"));
        assert_eq!(neighbourhood(ip("192.0.2.77")), "192.0.2.0/24");
        assert_eq!(neighbourhood(ip("2001:db8:0:1:2::3")), "2001:db8:0:1::/64");
    }
}
