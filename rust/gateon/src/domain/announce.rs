// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The packets that tell a network where an address is now. Without them
//! every host there goes on sending to the gateway that had it before, for as
//! long as it remembers that one.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A network card's address.
pub type Mac = [u8; 6];

const EVERYONE: Mac = [0xff; 6];
/// All IPv6 hosts on a link, and the address their cards hear it at.
const ALL_NODES: (Ipv6Addr, Mac) = (Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), [0x33, 0x33, 0, 0, 0, 1]);

/// The frame that says that `ip` is at `mac`.
pub fn frame(ip: IpAddr, mac: Mac) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => arp(ip, mac),
        IpAddr::V6(ip) => neighbour(ip, mac),
    }
}

/// An ARP announcement (RFC 5227, section 3): somebody asks for an address
/// that is their own.
fn arp(ip: Ipv4Addr, mac: Mac) -> Vec<u8> {
    let mut out = [EVERYONE, mac].concat();
    // ARP, for Ethernet and IPv4, whose addresses are so long; a request.
    out.extend([0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]);
    out.extend(mac);
    out.extend(ip.octets());
    out.extend([0; 6]);
    out.extend(ip.octets());
    // The least an Ethernet frame holds.
    out.resize(60, 0);
    out
}

/// An unsolicited neighbour advertisement (RFC 4861, section 7.2.6).
fn neighbour(ip: Ipv6Addr, mac: Mac) -> Vec<u8> {
    let (to, card) = ALL_NODES;
    // Its kind, no checksum yet, and that it replaces what is known.
    let mut message = vec![136, 0, 0, 0, 0x20, 0, 0, 0];
    message.extend(ip.octets());
    message.extend([2, 1]);
    message.extend(mac);
    let length = u8::try_from(message.len()).unwrap_or(u8::MAX);
    let sum = checksum(&[&ip.octets(), &to.octets(), &[0, 0, 0, length, 0, 0, 0, 58], &message]);
    message.iter_mut().skip(2).zip(sum.to_be_bytes()).for_each(|(place, byte)| *place = byte);
    let mut out = [card, mac].concat();
    // IPv6 with ICMPv6 in it, that no router has passed on.
    out.extend([0x86, 0xdd, 0x60, 0, 0, 0, 0, length, 58, 255]);
    out.extend(ip.octets());
    out.extend(to.octets());
    out.extend(message);
    out
}

/// The Internet checksum (RFC 1071) of these, each of an even length.
fn checksum(parts: &[&[u8]]) -> u16 {
    let pairs = parts.iter().flat_map(|part| part.chunks(2));
    let word = |pair: &[u8]| pair.iter().fold(0, |sum, byte| sum << 8 | u32::from(*byte));
    let sum: u32 = pairs.map(word).sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    !u16::try_from((folded & 0xffff) + (folded >> 16)).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: Mac = [2, 0, 0, 0, 0, 9];

    #[test]
    fn an_address_is_asked_for_by_whoever_has_it() {
        let frame = frame([192, 0, 2, 1].into(), MAC);
        let (head, rest) = frame.split_at_checked(22).unwrap_or_default();
        assert_eq!(head, [255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 0, 9, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        assert_eq!(rest.get(..20), Some(&[2, 0, 0, 0, 0, 9, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1][..]));
        assert_eq!(frame.len(), 60);
    }

    #[test]
    fn the_checksum_is_the_one_a_receiver_computes() {
        // RFC 1071's own example.
        assert_eq!(checksum(&[&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]]), !0xddf2);
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let frame = frame(ip.into(), MAC);
        let message = frame.get(54..).unwrap_or_default();
        assert_eq!((frame.len(), message.len()), (86, 32));
        let sum = checksum(&[&ip.octets(), &ALL_NODES.0.octets(), &[0, 0, 0, 32, 0, 0, 0, 58], message]);
        assert_eq!(sum, 0, "with its checksum in it, a message adds up to nothing");
    }
}
