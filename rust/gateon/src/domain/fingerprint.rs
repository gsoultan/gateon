// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a client can be told by, whatever it says it is.

use aws_lc_rs::digest::{SHA256, digest};
use data_encoding::HEXLOWER;

/// The beginning of the SHA-256 of the names of the headers that are there,
/// each with a comma after it: of none, of `Accept-Language`, of
/// `User-Agent`, and of both.
const NAMES: [&[u8; 12]; 4] = [b"e3b0c44298fc", b"875249ece077", b"494aa2c544e1", b"7e33b58890ac"];

/// The extensions that say where a client wants to go and what it will speak
/// there. They are not the same for every host, and are only counted.
const SERVER_NAME: u16 = 0;
const PROTOCOLS: u16 = 16;

/// What a client says first in a handshake.
#[derive(Clone, Debug)]
pub struct Greeting<'a> {
    /// Whether it came over QUIC.
    pub is_quic: bool,
    /// The newest version it speaks.
    pub version: u16,
    /// The cipher suites.
    pub suites: Vec<u16>,
    /// The extensions.
    pub extensions: Vec<u16>,
    /// The protocol it would like most.
    pub protocol: Option<&'a [u8]>,
    /// The schemes of signatures, in its order.
    pub schemes: Vec<u16>,
}

/// Whether a number means nothing. A browser draws some of these for every
/// connection (RFC 8701), and would be another client every time.
pub fn is_grease(number: u16) -> bool {
    let [high, low] = number.to_be_bytes();
    high == low && low & 0x0f == 0x0a
}

/// The beginning of the SHA-256 of numbers, and of others after those.
fn hashed(numbers: &[u16], others: &[u16]) -> String {
    if numbers.is_empty() && others.is_empty() {
        return "0".repeat(12);
    }
    let list = |numbers: &[u16]| numbers.iter().map(|n| format!("{n:04x}")).collect::<Vec<_>>().join(",");
    let tail = if others.is_empty() { String::new() } else { format!("_{}", list(others)) };
    let hash = digest(&SHA256, format!("{}{tail}", list(numbers)).as_bytes());
    HEXLOWER.encode(hash.as_ref().get(..6).unwrap_or_default())
}

/// The first and the last letter of a protocol. One that has others there,
/// which could be anything, is told by its bytes.
fn ends(protocol: &[u8]) -> [char; 2] {
    let (Some(first), Some(last)) = (protocol.first(), protocol.last()) else { return ['0'; 2] };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        return [char::from(*first), if protocol.len() == 1 { '0' } else { char::from(*last) }];
    }
    let digit = |half: u8| char::from_digit(half.into(), 16).unwrap_or('0');
    [digit(first >> 4), digit(last & 0x0f)]
}

/// The JA4 of a client, as its authors define it, so that it is the one
/// others know it by.
pub fn ja4(mut greeting: Greeting<'_>) -> String {
    [&mut greeting.suites, &mut greeting.extensions, &mut greeting.schemes]
        .into_iter()
        .for_each(|all| all.retain(|n| !is_grease(*n)));
    let Greeting { is_quic, version, mut suites, mut extensions, protocol, schemes } = greeting;
    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    };
    let way = if is_quic { 'q' } else { 't' };
    let to = if extensions.contains(&SERVER_NAME) { 'd' } else { 'i' };
    let (many, more) = (suites.len().min(99), extensions.len().min(99));
    let [first, last] = ends(protocol.unwrap_or_default());
    suites.sort_unstable();
    extensions.retain(|n| ![SERVER_NAME, PROTOCOLS].contains(n));
    extensions.sort_unstable();
    format!("{way}{version}{to}{many:02}{more:02}{first}{last}_{}_{}", hashed(&suites, &[]), hashed(&extensions, &schemes))
}

/// How long a JA4 is.
const JA4: usize = 36;

/// What a request shows of who sent it.
#[derive(Clone, Copy, Debug)]
pub struct Shown<'a> {
    /// Its method.
    pub method: &'a str,
    /// The version of HTTP, as two digits.
    pub version: [u8; 2],
    /// Whether it has cookies.
    pub has_cookie: bool,
    /// Whether it says where it comes from.
    pub has_referer: bool,
    /// Whether it says which languages are read.
    pub has_language: bool,
    /// Whether it says what the client is.
    pub has_agent: bool,
    /// The first and the last letter of the protocol agreed on with TLS, and
    /// zeros where there is none.
    pub protocol: [u8; 2],
}

/// The JA4H of a request. What it is known by later is cut out of it by
/// place, so that nothing in it may move.
pub fn ja4h(shown: &Shown<'_>) -> [u8; 23] {
    let mut method = shown.method.bytes().map(|b| b.to_ascii_lowercase());
    let (first, second) = (method.next().unwrap_or(b'o'), method.next().unwrap_or(b'0'));
    let (major, minor) = (shown.version[0], shown.version[1]);
    let cookie = if shown.has_cookie { b'c' } else { b'n' };
    let referer = if shown.has_referer { b'r' } else { b'n' };
    let count = b'0' + u8::from(shown.has_language) + u8::from(shown.has_agent);
    let [start, end] = shown.protocol;
    let names = match (shown.has_language, shown.has_agent) {
        (false, false) => NAMES[0],
        (true, false) => NAMES[1],
        (false, true) => NAMES[2],
        (true, true) => NAMES[3],
    };
    let mut all = [0; 23];
    let (before, after) = all.split_at_mut(11);
    before.copy_from_slice(&[first, second, major, minor, cookie, referer, b'0', count, start, end, b'_']);
    after.copy_from_slice(names);
    all
}

/// Whether a text is a JA4, as `t13d1516h2_8daaf6152771_b0da82dd1658`.
pub fn is_ja4(text: &str) -> bool {
    text.len() == JA4
        && text.bytes().enumerate().all(|(at, c)| match at {
            10 | 23 => c == b'_',
            0..10 => c.is_ascii_alphanumeric(),
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// A JA4, where there is one, and a JA4H as one text.
pub fn joined(ja4: Option<&str>, ja4h: &[u8; 23]) -> String {
    let http = String::from_utf8_lossy(ja4h);
    ja4.map_or_else(|| http.to_string(), |tls| format!("{tls}_{http}"))
}

/// The JA4 of what was joined, empty where it had none, and the JA4H.
pub fn apart(joined: &str) -> (&str, &str) {
    joined
        .split_at_checked(JA4)
        .and_then(|(tls, http)| Some((tls, http.strip_prefix('_')?)))
        .filter(|(tls, _)| is_ja4(tls))
        .unwrap_or(("", joined))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client in the definition of JA4, which draws this number.
    fn browser(drawn: u16) -> Greeting<'static> {
        Greeting {
            is_quic: false,
            version: 0x0304,
            suites: vec![
                drawn, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d,
                0x002f, 0x0035,
            ],
            extensions: vec![
                drawn,
                0x0000,
                0x0017,
                0xff01,
                0x000a,
                0x000b,
                0x0023,
                0x0010,
                0x0005,
                0x000d,
                0x0012,
                0x0033,
                0x002d,
                0x002b,
                0x001b,
                0x0015,
                0x4469,
                drawn ^ 0x1010,
            ],
            protocol: Some(b"h2"),
            schemes: vec![drawn, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
        }
    }

    #[test]
    fn a_client_is_known_by_what_everybody_knows_it_by() {
        for drawn in [0x0a0a, 0x1a1a, 0xfafa] {
            assert_eq!(ja4(browser(drawn)), "t13d1516h2_8daaf6152771_e5627efa2ab1", "{drawn:x}");
        }
        assert!(is_ja4(&ja4(browser(0x2a2a))) && !is_grease(0x0a1a) && !is_grease(0x1313));
        let quic = ja4(Greeting { is_quic: true, protocol: Some(b"h3"), ..browser(0x0a0a) });
        assert_eq!(quic, "q13d1516h3_8daaf6152771_e5627efa2ab1");
    }

    #[test]
    fn what_a_client_leaves_out_has_its_own_place() {
        let bare = Greeting {
            is_quic: false,
            version: 0x0303,
            suites: Vec::new(),
            extensions: Vec::new(),
            protocol: None,
            schemes: Vec::new(),
        };
        assert_eq!(ja4(bare.clone()), "t12i000000_000000000000_000000000000");
        let (listed, known) =
            (Greeting { suites: vec![0xc02f, 0x1301], extensions: vec![0x2b, 0x0a], ..bare.clone() }, |of: &str| {
                HEXLOWER.encode(digest(&SHA256, of.as_bytes()).as_ref().get(..6).unwrap_or_default())
            });
        assert_eq!(ja4(listed), format!("t12i020200_{}_{}", known("1301,c02f"), known("000a,002b")));
        // A client could write anything there, and it is cut by place.
        for (protocol, shown) in [(&b"_"[..], "5f"), (b"\xff\xfe", "fe"), (b"x", "x0"), (b"http/1.1", "h1"), (b"", "00")] {
            let all = ja4(Greeting { protocol: Some(protocol), suites: vec![1; 120], ..bare.clone() });
            assert!(is_ja4(&all) && all.starts_with(&format!("t12i9900{shown}_")), "{all}");
        }
    }

    #[test]
    fn a_request_is_told_as_it_always_was() {
        let shown = Shown {
            method: "GET",
            version: *b"11",
            has_cookie: false,
            has_referer: false,
            has_language: false,
            has_agent: true,
            protocol: *b"00",
        };
        assert_eq!(&ja4h(&shown), b"ge11nn0100_494aa2c544e1");
        let other = Shown { method: "M", version: *b"20", has_cookie: true, has_referer: true, has_language: true, ..shown };
        assert_eq!(&ja4h(&Shown { protocol: *b"h2", ..other }), b"m020cr02h2_7e33b58890ac");
    }

    #[test]
    fn two_halves_are_joined_and_taken_apart() {
        let (tls, http) = ("t13d1516h2_8daaf6152771_b0da82dd1658", b"ge11nn0100_494aa2c544e1");
        let both = joined(Some(tls), http);
        assert_eq!(both, "t13d1516h2_8daaf6152771_b0da82dd1658_ge11nn0100_494aa2c544e1");
        assert_eq!(apart(&both), (tls, "ge11nn0100_494aa2c544e1"));
        assert_eq!(apart(&joined(None, http)), ("", "ge11nn0100_494aa2c544e1"));
        assert!(is_ja4(tls) && ["", "x", &tls.replace('_', "-"), &tls.replace("8d", "8D"), &both].iter().all(|t| !is_ja4(t)));
    }

    #[test]
    fn the_names_are_what_they_hash_to() {
        for (names, known) in ["", "Accept-Language,", "User-Agent,", "Accept-Language,User-Agent,"].into_iter().zip(NAMES) {
            let hash: String =
                digest(&SHA256, names.as_bytes()).as_ref().iter().take(6).map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(hash.as_bytes(), known, "{names}");
        }
    }
}
