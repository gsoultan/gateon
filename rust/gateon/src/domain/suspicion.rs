// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is wrong with a request as such, whatever it says: no rule that
//! reads one value after another could tell.

use crate::domain::forward::is_alike;

/// The methods there are, where nobody says others.
const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
/// The longest name of a header.
const LONGEST_NAME: usize = 256;
/// The shortest text whose entropy says anything.
const LEAST: usize = 64;
/// The entropy above which a text is none, in bits for a byte.
pub const ENTROPY: f64 = 5.8;
/// How much of a body is measured, and how long it is at most.
pub const SAMPLE: usize = 2048;
/// As above.
pub const MEASURED: u64 = 1024 * 1024;

/// Headers that are as even as noise and always were, or that are looked at
/// by who knows them.
const KNOWN: [&str; 29] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-csrf-token",
    "x-xsrf-token",
    "sec-websocket-key",
    "x-api-key",
    "x-auth-token",
    "x-request-id",
    "x-correlation-id",
    "content-type",
    "accept-encoding",
    "user-agent",
    "referer",
    "host",
    "origin",
    "connection",
    "upgrade",
    "accept",
    "accept-language",
    "cache-control",
    "pragma",
    "dnt",
    "signature",
    "signature-input",
    "traceparent",
    "tracestate",
    "if-none-match",
    "x-forwarded-client-cert",
];
const KNOWN_STARTS: [&str; 7] = ["x-amz-", "x-goog-", "x-apple-", "x-ms-", "grpc-", "access-control-", "sec-ch-"];

/// A header: its name and its value.
pub type Header<'a> = (&'a str, &'a [u8]);

/// Shannon's entropy of what has so many of each byte.
pub fn entropy_of(counts: &[u32; 256]) -> f64 {
    let all: f64 = counts.iter().copied().map(f64::from).sum();
    let parts = counts.iter().filter(|count| **count > 0).map(|count| f64::from(*count) / all);
    -parts.map(|part| part * part.log2()).sum::<f64>()
}

/// Whether these bytes are too even to be a text. None when they are not, or
/// too few to tell.
pub fn is_noise(bytes: &[u8], most: f64) -> Option<f64> {
    if bytes.len() <= LEAST {
        return None;
    }
    let mut counts = [0u32; 256];
    for byte in bytes {
        if let Some(count) = counts.get_mut(usize::from(*byte)) {
            *count += 1;
        }
    }
    Some(entropy_of(&counts)).filter(|bits| *bits > most)
}

/// How a request breaks the rules of HTTP that not every server checks, so
/// that two of them would read two requests. With the status that says so.
pub fn broken<'a>(method: &str, allowed: &[String], headers: impl Iterator<Item = Header<'a>>) -> Option<(u16, &'static str)> {
    let is_allowed = if allowed.is_empty() { METHODS.contains(&method) } else { allowed.iter().any(|one| one == method) };
    if !is_allowed {
        return Some((405, "the method is not allowed"));
    }
    let (mut lengths, mut kinds) = (0, 0);
    for (name, value) in headers {
        if name.len() > LONGEST_NAME {
            return Some((431, "the name of a header is too long"));
        }
        // An underscore is a hyphen to some of them.
        if is_alike(name, "content-length") {
            lengths += 1 + value.iter().filter(|byte| **byte == b',').count();
        }
        kinds += usize::from(name.eq_ignore_ascii_case("content-type"));
    }
    match (lengths, kinds) {
        (2.., _) => Some((400, "the length of the body is said more than once")),
        (_, 2..) => Some((400, "the type of the body is said more than once")),
        _ => None,
    }
}

fn is_known(name: &str) -> bool {
    let starts = |start: &&str| name.get(..start.len()).is_some_and(|of| of.eq_ignore_ascii_case(start));
    KNOWN.iter().any(|known| known.eq_ignore_ascii_case(name)) || KNOWN_STARTS.iter().any(starts)
}

/// A header that hides something: its name, and how even it is.
pub fn hidden<'a>(mut headers: impl Iterator<Item = Header<'a>>, most: f64) -> Option<(&'a str, f64)> {
    headers.find_map(|(name, value)| if is_known(name) { None } else { Some((name, is_noise(value, most)?)) })
}

/// Whether a bearer says to be a token of a kind it cannot be.
pub fn is_forged(authorization: &str) -> bool {
    let Some(token) = authorization.strip_prefix("Bearer ").filter(|token| token.len() > 32 && token.contains('.')) else {
        return false;
    };
    let is_plain = |part: &str| part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    let count = token.split('.').count();
    if token.starts_with("eyJ") {
        // One that is encrypted has five parts.
        return !matches!(count, 3 | 5) || !token.split('.').all(is_plain);
    }
    if !["v1.", "v2.", "v3.", "v4."].iter().any(|version| token.starts_with(version)) {
        return false;
    }
    let is_of_use = token.split('.').nth(1).is_some_and(|of| matches!(of, "local" | "public"));
    !(matches!(count, 3 | 4) && is_of_use && token.split('.').all(is_plain))
}

/// How somebody who says to be a browser shows to be none: over HTTP/2 none
/// sends the one of these headers, and all send the other.
pub fn is_no_browser(agent: &str, is_http1: bool, has: impl Fn(&str) -> bool) -> Option<&'static str> {
    if is_http1 || !agent.contains("Mozilla/5.0") {
        None
    } else if has("connection") {
        Some("a browser sends no Connection header over HTTP/2")
    } else if !has("accept-encoding") {
        Some("a browser says what it can unpack")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_one_request() {
        let of = |method: &str, headers: &[(&'static str, &'static str)]| {
            let headers: Vec<Header<'_>> = headers.iter().map(|(name, value)| (*name, value.as_bytes())).collect();
            broken(method, &[], headers.into_iter()).map(|(status, _)| status)
        };
        assert_eq!(of("GET", &[("Content-Length", "1"), ("Content-Type", "a/b"), ("Accept", "a,b")]), None);
        assert_eq!(of("TRACE", &[]), Some(405));
        assert_eq!(broken("PURGE", &["PURGE".into()], std::iter::empty()), None);
        assert_eq!(broken("GET", &["PURGE".into()], std::iter::empty()).map(|(status, _)| status), Some(405));
        for twice in [&[("Content-Length", "1, 1")][..], &[("content-length", "1"), ("Content_Length", "2")]] {
            assert_eq!(of("POST", twice), Some(400));
        }
        assert_eq!(of("POST", &[("Content-Type", "a/b"), ("content-type", "a/b")]), Some(400));
        let long: &'static str = "x-aaaaaaaa".repeat(26).leak();
        assert_eq!(of("GET", &[(long, "")]), Some(431));
    }

    #[test]
    fn noise_in_a_header_is_found_and_a_text_is_not() {
        let noise: Vec<u8> = (0..=u8::MAX).cycle().skip(32).step_by(3).take(300).collect();
        let text = "a text like any other, and as long as it has to be to tell one from the other";
        let of = |name, value| hidden([(name, value)].into_iter(), ENTROPY).map(|(name, _)| name);
        assert_eq!(of("X-Data", &noise), Some("X-Data"));
        assert_eq!(of("Cookie", &noise), None);
        assert_eq!(of("X-Amz-Meta", &noise), None);
        assert_eq!(of("X-Data", text.as_bytes()), None);
        assert_eq!(of("X-Data", noise.get(..LEAST).unwrap_or_default()), None);
    }

    #[test]
    fn a_token_is_what_it_says() {
        let rest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        for (token, is) in [
            (format!("eyJ{rest}.b.c"), false),
            (format!("eyJ{rest}.b.c.d.e"), false),
            (format!("eyJ{rest}.b"), true),
            (format!("eyJ{rest}.b.c'--"), true),
            (format!("v4.public.{rest}"), false),
            (format!("v4.local.{rest}.b"), false),
            (format!("v4.secret.{rest}"), true),
            (format!("v4.public.{rest}'"), true),
            (format!("some.other.{rest}'"), false),
            ("eyJ.b".into(), false),
        ] {
            assert_eq!(is_forged(&format!("Bearer {token}")), is, "{token}");
        }
        assert!(!is_forged(&format!("Basic eyJ{rest}.b")));
    }

    #[test]
    fn a_browser_is_like_one() {
        let of = |agent, is_http1, headers: &[&str]| is_no_browser(agent, is_http1, |name| headers.contains(&name)).is_some();
        let browser = "Mozilla/5.0 (X11)";
        assert!(of(browser, false, &["connection", "accept-encoding"]) && of(browser, false, &[]));
        assert!(!of(browser, false, &["accept-encoding"]) && !of(browser, true, &[]) && !of("curl/8", false, &[]));
    }
}
