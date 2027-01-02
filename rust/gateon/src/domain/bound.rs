// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A session that is no good without the client certificate it began with:
//! beside the backend's cookie goes one that only this gateway can make, of
//! the session and the certificate.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use data_encoding::BASE64URL_NOPAD;

/// What sets it apart from anything else the same secret may be used for.
const LABEL: &str = "gateon tls_binding v1";

/// What of the session's cookie holds for the other one too: it goes
/// wherever the session does, and for as long.
const SHARED: [&str; 5] = ["path", "domain", "max-age", "expires", "partitioned"];

/// The name of the cookie beside the one called so.
pub fn name(cookie: &str) -> String {
    format!("{cookie}_binding")
}

/// What binds a session of the cookie called so to a certificate.
pub fn proof(key: &hmac::Key, cookie: &str, (certificate, session): (&[u8], &str)) -> String {
    let mut all = hmac::Context::with_key(key);
    [LABEL.as_bytes(), &[0], cookie.as_bytes(), &[0], digest(&SHA256, certificate).as_ref(), session.as_bytes()]
        .into_iter()
        .for_each(|part| all.update(part));
    BASE64URL_NOPAD.encode(all.sign().as_ref())
}

/// The cookie to set beside one that the backend sets, if that is the
/// session's.
pub fn beside(line: &str, key: &hmac::Key, cookie: &str, certificate: &[u8]) -> Option<String> {
    let mut parts = line.split(';').map(str::trim);
    let (_, session) = parts.next()?.split_once('=').filter(|(of, _)| of.trim() == cookie)?;
    let session = session.trim();
    let (mut kept, mut is_over, mut sites) = (String::new(), session.is_empty(), "Lax");
    for part in parts {
        let (what, value) = part.split_once('=').map_or((part, ""), |(what, value)| (what.trim(), value.trim()));
        if what.eq_ignore_ascii_case("samesite") && !value.is_empty() {
            sites = value;
        } else if SHARED.iter().any(|shared| what.eq_ignore_ascii_case(shared)) {
            is_over |= what.eq_ignore_ascii_case("max-age") && value.parse::<i64>().is_ok_and(|age| age <= 0);
            kept.push_str("; ");
            kept.push_str(part);
        }
    }
    let (proof, end) = if is_over { (String::new(), "; Max-Age=0") } else { (proof(key, cookie, (certificate, session)), "") };
    // Of two of a kind the last counts.
    Some(format!("{}={proof}{kept}{end}; HttpOnly; Secure; SameSite={sites}", name(cookie)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_binds_goes_where_the_session_goes() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"0123456789abcdef0123456789abcdef");
        let beside = |line: &str| beside(line, &key, "sid", b"certificate");
        let bound = proof(&key, "sid", (b"certificate", "a=b"));
        let all =
            beside("sid=a=b; Path=/shop; Domain=a.example; HttpOnly; max-age=60; SameSite=None; Partitioned").unwrap_or_default();
        let kept = "; Path=/shop; Domain=a.example; max-age=60; Partitioned; HttpOnly; Secure; SameSite=None";
        assert_eq!(all, format!("sid_binding={bound}{kept}"));
        assert_eq!(beside(" sid = a=b ").unwrap_or_default(), format!("sid_binding={bound}; HttpOnly; Secure; SameSite=Lax"));
        for over in ["sid=; Path=/", "sid=a; Path=/; Max-Age=0", "sid=a; Path=/; Max-Age=-1"] {
            let all = beside(over).unwrap_or_default();
            assert!(all.starts_with("sid_binding=; Path=/") && all.contains("; Max-Age=0; HttpOnly"), "{all}");
        }
        for other in ["side=1", "SID=1", "sid", "a=1; sid=2", ""] {
            assert_eq!(beside(other), None, "{other}");
        }
    }

    #[test]
    fn nothing_else_has_the_same_proof() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"0123456789abcdef0123456789abcdef");
        let one = proof(&key, "sid", (b"a", "b"));
        // Made with another tool, so that every gateway of a route agrees.
        assert_eq!(one, "f9zGHMcTGsEqGVkwHzYkfI-sNzPnJZLWEv8qi43u-9g");
        for (cookie, certificate, session) in [("side", "a", "b"), ("sid", "b", "b"), ("sid", "a", "c"), ("sid", "a", "")] {
            assert_ne!(proof(&key, cookie, (certificate.as_bytes(), session)), one);
        }
    }
}
