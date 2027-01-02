// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a client can be told by, whatever it says it is.

/// The beginning of the SHA-256 of the names of the headers that are there,
/// each with a comma after it: of none, of `Accept-Language`, of
/// `User-Agent`, and of both.
const NAMES: [&[u8; 12]; 4] = [b"e3b0c44298fc", b"875249ece077", b"494aa2c544e1", b"7e33b58890ac"];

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
    use aws_lc_rs::digest::{SHA256, digest};

    use super::*;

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
