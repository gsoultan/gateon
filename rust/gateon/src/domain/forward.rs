// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is passed on of a request and of its answer.

use gateon_proto::v1::route::StreamMode;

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

/// The headers that only what stands before a program sends it: each has the
/// program answer another path, or run another method, than the one that was
/// asked for, or leave out its own checks. This gateway stands there, and has
/// decided about the path and the method of the request itself.
const INTERNAL: [&str; 8] = [
    "X-Middleware-Subrequest",
    "X-Original-Url",
    "X-Rewrite-Url",
    "X-Original-Uri",
    "X-Override-Url",
    "X-Http-Method-Override",
    "X-Http-Method",
    "X-Method-Override",
];

/// Which answers of a route are streams. One that is not has to be out within
/// the time the entrypoint gives an answer; a stream may be quiet for a while
/// and goes on for hours.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Streams {
    /// Those that say to be events, and not how long they are.
    #[default]
    Events,
    /// All of them.
    All,
    /// None.
    None,
}

impl Streams {
    /// What a route asks for, where that is known.
    pub fn of(mode: StreamMode) -> Self {
        match mode {
            StreamMode::Always => Self::All,
            StreamMode::Never => Self::None,
            StreamMode::Auto => Self::Events,
        }
    }

    /// Whether an answer of this status, `kind` and length is one. A stored
    /// file that only says to be events has a length, and a client could hold
    /// it for hours by not reading it.
    pub fn has(self, status: u16, kind: Option<&str>, length: Option<u64>) -> bool {
        let is_events = |kind: &str| {
            let name = kind.split([';', ' ', '\t']).next().unwrap_or_default();
            name.eq_ignore_ascii_case("text/event-stream")
        };
        match self {
            Self::Events => status == 200 && length.is_none() && kind.is_some_and(|kind| is_events(kind.trim_start())),
            Self::All => true,
            Self::None => false,
        }
    }
}

/// Which of them clients may send after all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Internal([bool; INTERNAL.len()]);

impl Internal {
    /// Reads names that are separated by commas.
    ///
    /// # Errors
    /// The name that is none of them.
    pub fn parse(names: &str) -> Result<Self, String> {
        let mut may = Self::default();
        for name in names.split(',').map(str::trim).filter(|name| !name.is_empty()) {
            let flag = may.0.iter_mut().zip(INTERNAL).find(|(_, one)| one.eq_ignore_ascii_case(name));
            *flag.ok_or_else(|| name.to_owned())?.0 = true;
        }
        Ok(may)
    }

    /// Which of them, and under what name, a header is that no client may
    /// send, in whatever spelling.
    pub fn forbids(&self, name: &str) -> Option<(usize, &'static str)> {
        if !matches!(name.as_bytes().first(), Some(b'x' | b'X')) {
            return None;
        }
        let all = self.0.iter().zip(INTERNAL).enumerate();
        all.filter(|(_, (may, _))| !**may).find(|(_, (_, one))| is_alike(one, name)).map(|(at, (_, one))| (at, one))
    }

    /// All there are.
    pub fn names() -> impl Iterator<Item = &'static str> {
        INTERNAL.into_iter()
    }
}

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
    fn what_only_a_proxy_says_is_no_clients() {
        let none = Internal::default();
        for (at, name) in Internal::names().enumerate() {
            assert_eq!(none.forbids(&name.to_lowercase()), Some((at, name)));
            assert_eq!(none.forbids(&name.replace('-', "_")), Some((at, name)));
        }
        assert_eq!(none.forbids("X.Original-URL").map(|(_, name)| name), Some("X-Original-Url"));
        for other in ["X-Original", "X-Original-Urls", "Original-Url", "Y-Original-Url", ""] {
            assert_eq!(none.forbids(other), None, "{other}");
        }
        let some = Internal::parse(" x-http-method-override,, X-Original-URL").unwrap_or_default();
        assert!(some.forbids("X-HTTP-Method-Override").is_none() && some.forbids("x_original_url").is_none());
        assert!(some.forbids("X-Http-Method").is_some() && some.forbids("X-Original-Uri").is_some());
        assert_eq!(Internal::parse("X-Original-URL, X-Secret"), Err("X-Secret".to_owned()));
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
