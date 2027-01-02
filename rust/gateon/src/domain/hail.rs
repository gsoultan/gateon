// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a backend is told of the client before anything else: the header of
//! the PROXY protocol.

use std::net::{IpAddr, SocketAddr};

use gateon_proto::v1::{ProxyProtocolVersion, Target};

/// What the second version begins with.
const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// Which version a backend expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// A line of text.
    One,
    /// A binary header.
    Two,
}

impl Version {
    /// The one a target asks for, if it does. The first is the usual one.
    pub fn of(target: &Target) -> Option<Self> {
        let version = match target.proxy_protocol_version {
            ProxyProtocolVersion::V2 => Self::Two,
            _ => Self::One,
        };
        target.proxy_protocol_enabled.then_some(version)
    }

    /// Says that a connection is from one address to another, or that it is
    /// the gateway's own and nobody else's.
    pub fn header(self, ends: Option<(SocketAddr, SocketAddr)>) -> Vec<u8> {
        let ends = ends.map(|(from, to)| (same_kind(from.ip(), to.ip()), from.port(), to.port()));
        match self {
            Self::One => match ends {
                Some(((from, to), sent, got)) => {
                    let family = if from.is_ipv4() { "TCP4" } else { "TCP6" };
                    format!("PROXY {family} {from} {to} {sent} {got}\r\n").into_bytes()
                }
                None => b"PROXY UNKNOWN\r\n".to_vec(),
            },
            Self::Two => second(ends),
        }
    }
}

/// Both as IPv4 when both are, and else both as IPv6: the header has one
/// family for the two.
fn same_kind(from: IpAddr, to: IpAddr) -> (IpAddr, IpAddr) {
    let wide = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => IpAddr::V6(ip.to_ipv6_mapped()),
        IpAddr::V6(_) => ip,
    };
    match (from.to_canonical(), to.to_canonical()) {
        (from, to) if from.is_ipv4() == to.is_ipv4() => (from, to),
        (from, to) => (wide(from), wide(to)),
    }
}

fn second(ends: Option<((IpAddr, IpAddr), u16, u16)>) -> Vec<u8> {
    let mut out = SIGNATURE.to_vec();
    let Some(((from, to), sent, got)) = ends else {
        // A connection of the gateway's own, about which there is no more to
        // say.
        out.extend_from_slice(&[0x20, 0, 0, 0]);
        return out;
    };
    out.extend_from_slice(if from.is_ipv4() { &[0x21, 0x11, 0, 12] } else { &[0x21, 0x21, 0, 36] });
    for ip in [from, to] {
        match ip {
            IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
            IpAddr::V6(ip) => out.extend_from_slice(&ip.octets()),
        }
    }
    out.extend_from_slice(&sent.to_be_bytes());
    out.extend_from_slice(&got.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(version: Version, from: &str, to: &str) -> Option<Vec<u8>> {
        Some(version.header(Some((from.parse().ok()?, to.parse().ok()?))))
    }

    #[test]
    fn the_first_version_is_a_line() {
        for (from, to, line) in [
            ("[::ffff:192.0.2.1]:4000", "[::ffff:10.0.0.1]:25", "PROXY TCP4 192.0.2.1 10.0.0.1 4000 25\r\n"),
            ("[2001:db8::1]:4000", "[2001:db8::2]:25", "PROXY TCP6 2001:db8::1 2001:db8::2 4000 25\r\n"),
            ("192.0.2.1:4000", "[2001:db8::2]:25", "PROXY TCP6 ::ffff:192.0.2.1 2001:db8::2 4000 25\r\n"),
        ] {
            assert_eq!(said(Version::One, from, to).as_deref(), Some(line.as_bytes()));
        }
        assert_eq!(Version::One.header(None), b"PROXY UNKNOWN\r\n");
    }

    #[test]
    fn the_second_version_is_binary() {
        let four = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\xc0\0\x02\x01\x0a\0\0\x01\x0f\xa0\0\x19";
        assert_eq!(said(Version::Two, "192.0.2.1:4000", "10.0.0.1:25").as_deref(), Some(four.as_slice()));
        let six = said(Version::Two, "192.0.2.1:4000", "[2001:db8::2]:25").unwrap_or_default();
        let wide = b"\x21\x21\0\x24\0\0\0\0\0\0\0\0\0\0\xff\xff\xc0\0\x02\x01\x20\x01\x0d\xb8";
        assert_eq!((six.len(), six.get(12..36)), (52, Some(wide.as_slice())));
        assert_eq!(Version::Two.header(None), b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0");
    }
}
