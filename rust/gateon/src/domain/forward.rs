// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is passed on of a request and of its answer.

/// The headers that speak of one connection, and say nothing of the next.
const HOPS: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The headers the gateway answers for. Whatever a client sends under these
/// names is replaced, and so is every spelling a backend may take for them:
/// PHP, WSGI and nginx read `X_Real_IP` as `X-Real-IP`.
const VOUCHED: [&str; 13] = [
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-ssl",
    "x-gateon-ja4",
    "x-gateon-reputation",
    "x-gateon-fingerprint",
    "x-gateon-anomaly-score",
    "x-gateon-threat-type",
    "x-gateon-waf-matched",
    "x-gateon-ip-reputation-score",
    "x-gateon-ip-reputation-block",
];

/// Whether a header is about the connection it came over. `named` is the
/// value of `Connection`, which adds names of its own.
pub fn is_hop(name: &str, named: Option<&str>) -> bool {
    HOPS.iter().any(|hop| hop.eq_ignore_ascii_case(name))
        || named.is_some_and(|named| named.split(',').any(|one| one.trim().eq_ignore_ascii_case(name)))
}

/// Whether a value of `Connection` names headers, besides what it says of the
/// connection itself.
pub fn names_more(connection: &str) -> bool {
    connection.split(',').map(str::trim).any(|one| !one.is_empty() && !is_hop(one, None) && !one.eq_ignore_ascii_case("close"))
}

/// The names of headers that answers have all the time.
const USUAL: [&str; 40] = [
    "Content-Type",
    "Date",
    "Server",
    "Cache-Control",
    "ETag",
    "Last-Modified",
    "Vary",
    "Set-Cookie",
    "Content-Encoding",
    "Location",
    "Expires",
    "Accept-Ranges",
    "Content-Range",
    "Content-Disposition",
    "Content-Language",
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Methods",
    "Access-Control-Allow-Headers",
    "Access-Control-Allow-Credentials",
    "Access-Control-Expose-Headers",
    "Access-Control-Max-Age",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "WWW-Authenticate",
    "Retry-After",
    "Age",
    "Link",
    "Allow",
    "Pragma",
    "Alt-Svc",
    "X-Powered-By",
    "X-Request-Id",
    "Server-Timing",
];

/// A header's name as it is usually written, if it is a usual one.
pub fn usual_name(name: &str) -> Option<&'static str> {
    USUAL.iter().find(|usual| usual.eq_ignore_ascii_case(name)).copied()
}

/// Whether a backend could take a header for one the gateway answers for.
pub fn is_vouched(name: &str) -> bool {
    // Nobody in between may say who the client is, in any spelling of it.
    if name.eq_ignore_ascii_case("forwarded") {
        return true;
    }
    matches!(name.as_bytes().first(), Some(b'x' | b'X')) && VOUCHED.iter().any(|vouched| is_alike(vouched, name))
}

/// Whether a backend could take one header's name for the other's.
pub fn is_alike(a: &str, b: &str) -> bool {
    let folded = |byte: u8| if matches!(byte, b'_' | b'.') { b'-' } else { byte.to_ascii_lowercase() };
    a.len() == b.len() && a.bytes().map(folded).eq(b.bytes().map(folded))
}

/// What `Cookie` holds besides the dashboard's own session, which is nobody
/// else's business. `None` when it holds no session.
pub fn without_session(cookies: &str, sessions: &[&str]) -> Option<String> {
    let is_session = |pair: &str| sessions.contains(&pair.split('=').next().unwrap_or_default().trim());
    if !cookies.split(';').any(is_session) {
        return None;
    }
    let kept: Vec<&str> = cookies.split(';').map(str::trim).filter(|pair| !is_session(pair)).collect();
    Some(kept.join("; "))
}

/// Whether `Host` is a name or an address, with a port or without: what is
/// behind may make links of it, or look something up by it.
pub fn is_host(host: &str) -> bool {
    !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~:[]".contains(&b))
}

/// Whether the same request may be sent a second time when the connection
/// turned out to be closed.
pub fn is_repeatable(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_about_the_connection_stays_here() {
        assert!(is_hop("Connection", None) && is_hop("TE", None) && !is_hop("X-Secret", None));
        assert!(is_hop("x-secret", Some("close, X-Secret")) && !is_hop("X-Other", Some("close, X-Secret")));
    }

    #[test]
    fn a_connection_can_name_more_than_itself() {
        assert!(names_more("close, X-Secret") && !names_more("Keep-Alive, Upgrade") && !names_more("close,"));
        assert_eq!((usual_name("content-type"), usual_name("x-own")), (Some("Content-Type"), None));
    }

    #[test]
    fn no_spelling_of_what_the_gateway_says_gets_through() {
        for name in ["X-Real-IP", "x_real_ip", "X.Forwarded_For", "x-forwarded-proto", "X_Gateon_Ja4"] {
            assert!(is_vouched(name), "{name}");
        }
        for name in ["X-Real-IPs", "X-Request-Id", "X-Forwarded", "", "X-Forwarded-Port"] {
            assert!(!is_vouched(name), "{name}");
        }
    }

    #[test]
    fn a_host_is_a_name_or_an_address() {
        assert!(["a", "a.example:80", "[::1]:80", "x_y.example."].into_iter().all(is_host));
        assert!(!["", "a b", "u:p@a", "a/b", "a,b", "a?"].into_iter().any(is_host));
    }

    #[test]
    fn the_dashboards_session_is_not_passed_on() {
        let sessions = ["__Host-s", "s"];
        assert_eq!(without_session("a=1; b=2", &sessions), None);
        assert_eq!(without_session("a=1; s=secret;b=2", &sessions).as_deref(), Some("a=1; b=2"));
        assert_eq!(without_session("__Host-s=secret", &sessions).as_deref(), Some(""));
    }
}
