// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whom a block is for: an address, or one build of client on one network.
//!
//! A fingerprint tells which software asks, not who: everybody with the same
//! browser has the same one. So it never stands for somebody by itself, only
//! together with the network they are on.

use std::borrow::Cow;
use std::net::IpAddr;

use super::network::{Network, client, neighbourhood};

/// Between a build and its network. Neither has one in it.
const BETWEEN: char = '|';
/// The longest name there is.
const LONGEST: usize = 256;
/// The HTTP half of a fingerprint, such as `ge11cr0200_7e33b58890ac`: two
/// letters of the method, the version, whether there was a cookie and a
/// referer, how many headers, two more letters, and a hash of which.
const HTTP_HALF: usize = 23;

/// Somebody who can be blocked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// An IPv4 address, or the /64 of an IPv6 one: whoever has one address of
    /// it has them all.
    Address(IpAddr),
    /// The clients of one build on one network.
    Build {
        /// The part of their fingerprint that no request changes.
        class: String,
        /// Theirs, such as `203.0.113.0/24`.
        network: String,
    },
}

impl Source {
    /// Reads an address, or a fingerprint with an address or a network after
    /// it: `<fingerprint>|203.0.113.7`. A fingerprint alone is nobody.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.len() > LONGEST || text.contains(char::is_control) {
            return None;
        }
        if let Ok(ip) = text.parse() {
            return Some(Self::Address(client(ip)));
        }
        let (fingerprint, place) = text.rsplit_once(BETWEEN).filter(|(f, _)| !f.is_empty())?;
        let ip = place.parse().ok().or_else(|| {
            Network::parse(place)?;
            place.split('/').next()?.parse().ok()
        })?;
        Some(Self::Build { class: class(fingerprint).into_owned(), network: neighbourhood(ip) })
    }

    /// What it is kept and listed under. Read again, it is the same one.
    pub fn key(&self) -> String {
        match self {
            Self::Address(ip) => ip.to_string(),
            Self::Build { class, network } => format!("{class}{BETWEEN}{network}"),
        }
    }

    /// Everybody it is, for a person.
    pub fn reach(&self) -> String {
        match self {
            Self::Address(ip) if ip.is_ipv6() => format!("{ip}/64, which is every address one customer there has"),
            Self::Address(ip) => ip.to_string(),
            Self::Build { class, network } => format!("the clients of the build {class} on {network}"),
        }
    }
}

/// The part of a fingerprint that stays the same from one request to the
/// next: what the TLS client is, where there was TLS. Without it, the HTTP
/// half, but for the method and for whether there was a cookie and a
/// referer, or a client that is refused would leave its referer out and be
/// another.
pub fn class(fingerprint: &str) -> Cow<'_, str> {
    let split = fingerprint.len().checked_sub(HTTP_HALF).and_then(|at| fingerprint.split_at_checked(at));
    let Some((tls, http)) = split.filter(|(tls, http)| (tls.is_empty() || tls.ends_with('_')) && is_http_half(http)) else {
        return Cow::Borrowed(fingerprint);
    };
    match tls.strip_suffix('_') {
        Some(tls) if !tls.is_empty() => Cow::Borrowed(tls),
        _ => http.char_indices().map(|(at, c)| if matches!(at, 0 | 1 | 4 | 5) { '-' } else { c }).collect(),
    }
}

fn is_http_half(text: &str) -> bool {
    text.chars().enumerate().all(|(at, c)| match at {
        0 | 1 | 8 | 9 => c.is_ascii(),
        4 => matches!(c, 'c' | 'n' | '-'),
        5 => matches!(c, 'r' | 'n' | '-'),
        2 | 3 | 6 | 7 => c.is_ascii_digit(),
        10 => c == '_',
        _ => c.is_ascii_digit() || ('a'..='f').contains(&c),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TLS: &str = "t13d1516h2_8daaf6152771_b0da82dd1658";

    #[test]
    fn whoever_is_named_has_one_key() {
        for (text, key) in [
            (" 203.0.113.7 ", "203.0.113.7"),
            ("::ffff:203.0.113.7", "203.0.113.7"),
            ("2001:db8:1:2:3::5", "2001:db8:1:2::"),
            (&format!("{TLS}|203.0.113.7"), &format!("{TLS}|203.0.113.0/24")),
            (&format!("{TLS}|203.0.113.0/24"), &format!("{TLS}|203.0.113.0/24")),
            (&format!("{TLS}_ge11cr0200_7e33b58890ac|2001:db8:1:2:3::5"), &format!("{TLS}|2001:db8:1:2::/64")),
            ("ge11cr0200_7e33b58890ac|203.0.113.7", "--11--0200_7e33b58890ac|203.0.113.0/24"),
        ] {
            let read = Source::parse(text).map(|s| s.key());
            assert_eq!(read.as_deref(), Some(key), "{text}");
            assert_eq!(Source::parse(key).map(|s| s.key()).as_deref(), Some(key), "{key}");
        }
        let long = format!("{}|203.0.113.7", "a".repeat(LONGEST));
        for text in ["", TLS, "|203.0.113.7", "a|", "a|there", "a|203.0.113.0/33", "a\n|203.0.113.7", &long] {
            assert_eq!(Source::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn what_a_client_can_change_is_no_part_of_what_it_is() {
        let plain = ["ge11cr0200_7e33b58890ac", "po11nn0200_7e33b58890ac", "--11--0200_7e33b58890ac"];
        assert!(plain.iter().all(|f| class(f) == "--11--0200_7e33b58890ac"));
        assert!(plain.iter().all(|f| class(&format!("{TLS}_{f}")) == TLS));
        for other in [TLS, "", "x", "ge11cr0200-7e33b58890ac", "ge11xr0200_7e33b58890ac", "éééééééééééé"] {
            assert_eq!(class(other), other);
        }
    }
}
