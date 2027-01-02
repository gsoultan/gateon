// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a browser is told about a request from another site's page.

use super::super::rule::Asked;
use super::message::Cors;

/// What keeps a page from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Its site is not one of those that may.
    Origin,
    /// The method is not one of those it may use.
    Method,
    /// It wants to send a header it may not.
    Headers,
}

/// The answer to a page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ruling {
    /// Whether the browser asks before it sends the request. The gateway
    /// answers that itself.
    pub is_preflight: bool,
    /// Why the browser keeps the answer from the page, if it does.
    pub refusal: Option<Refusal>,
    /// The headers of the answer. Without the first of them a browser shows
    /// the page nothing.
    pub headers: Vec<(&'static str, String)>,
}

/// Whether `origin`, in small letters, is `pattern`. A `*` in it stands for
/// a part of the host and nothing else: with a slash or a colon in it, it
/// would be another site's.
fn is_origin(pattern: &str, origin: &str) -> bool {
    match pattern.split_once('*') {
        _ if pattern == "*" => true,
        None => pattern == origin,
        Some((before, after)) => {
            let part = origin.strip_prefix(before).and_then(|rest| rest.strip_suffix(after));
            part.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b)))
        }
    }
}

fn is_listed(list: &[String], asked: &str) -> bool {
    list.iter().any(|item| item == "*" || item.eq_ignore_ascii_case(asked))
}

impl Cors {
    fn is_for_all(&self) -> bool {
        self.origins.iter().any(|origin| origin == "*")
    }

    /// Answers a page's request; `None` when it is not one of another
    /// site's page.
    pub fn judge(&self, asked: &Asked<'_>) -> Option<Ruling> {
        let origin = (asked.header)("origin").filter(|origin| !origin.is_empty())?;
        let wanted = (asked.header)("access-control-request-method").filter(|m| !m.is_empty() && asked.method == "OPTIONS");
        let headers = wanted.and((asked.header)("access-control-request-headers")).unwrap_or_default();
        let mut list = headers.split(',').map(str::trim).filter(|name| !name.is_empty());
        let (method, small) = (wanted.unwrap_or(asked.method), origin.to_ascii_lowercase());
        let refusal = if !self.origins.iter().any(|pattern| is_origin(pattern, &small)) {
            Some(Refusal::Origin)
        } else if method != "OPTIONS" && !self.methods.iter().any(|m| m == "*" || m == method) {
            Some(Refusal::Method)
        } else if !list.all(|name| is_listed(&self.headers, name)) {
            Some(Refusal::Headers)
        } else {
            None
        };
        let mut told = Vec::new();
        if refusal.is_none() {
            told.push(("Access-Control-Allow-Origin", if self.is_for_all() { "*".into() } else { origin.to_owned() }));
            if self.has_credentials {
                told.push(("Access-Control-Allow-Credentials", "true".into()));
            }
            if wanted.is_some() {
                self.allow(method, headers, &mut told);
            } else if !self.exposed.is_empty() {
                told.push(("Access-Control-Expose-Headers", self.exposed.join(", ")));
            }
        }
        // An answer for one site is no answer for another: no cache may
        // give it to both.
        if wanted.is_some() {
            told.push(("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers".into()));
        } else if !self.is_for_all() {
            told.push(("Vary", "Origin".into()));
        }
        Some(Ruling { is_preflight: wanted.is_some(), refusal, headers: told })
    }

    fn allow(&self, method: &str, headers: &str, told: &mut Vec<(&'static str, String)>) {
        told.push(("Access-Control-Allow-Methods", method.to_owned()));
        if !headers.trim().is_empty() {
            told.push(("Access-Control-Allow-Headers", headers.to_owned()));
        }
        if self.age > 0 {
            told.push(("Access-Control-Max-Age", self.age.to_string()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cors(origins: &[&str]) -> Cors {
        let owned = |list: &[&str]| list.iter().map(|i| (*i).to_owned()).collect::<Vec<_>>();
        Cors {
            origins: owned(origins),
            methods: owned(&["GET", "PUT"]),
            headers: owned(&["Content-Type", "X-Trace"]),
            exposed: owned(&["X-Total"]),
            has_credentials: !origins.contains(&"*"),
            age: 60,
        }
    }

    fn judged(cors: &Cors, method: &str, headers: &[(&str, &str)]) -> Option<Ruling> {
        let header = |name: &str| headers.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        cors.judge(&Asked { method, host: "api.test", path: "/", header: &header })
    }

    #[test]
    fn only_the_sites_that_may_are_answered() {
        for (pattern, origin, may) in [
            ("https://a.test", "https://A.test", true),
            ("https://a.test", "https://a.test:8443", false),
            ("https://a.test", "http://a.test", false),
            ("https://a.test", "https://a.test.evil.test", false),
            ("https://*.a.test", "https://x.y.a.test", true),
            ("https://*.a.test", "https://a.test", false),
            ("https://*.a.test", "https://.a.test", false),
            ("https://*.a.test", "https://evil.test/.a.test", false),
            ("https://*.a.test", "https://evil.test:1.a.test", false),
            ("https://a*a.test", "https://a.test", false),
            ("*", "null", true),
            ("null", "null", true),
            ("https://a.test", "null", false),
        ] {
            let ruling = judged(&cors(&[pattern]), "GET", &[("origin", origin)]);
            let want = if may { None } else { Some(Refusal::Origin) };
            assert_eq!(ruling.as_ref().map(|r| r.refusal), Some(want), "{pattern} {origin}");
            let told = ruling.is_some_and(|r| r.headers.iter().any(|(name, _)| *name == "Access-Control-Allow-Origin"));
            assert_eq!(told, may, "{pattern} {origin}");
        }
        assert_eq!(judged(&cors(&["*"]), "GET", &[]), None);
        assert_eq!(judged(&cors(&[]), "GET", &[("origin", "https://a.test")]).and_then(|r| r.refusal), Some(Refusal::Origin));
    }

    #[test]
    fn a_browser_that_asks_first_is_told_what_it_asked() {
        let site = ("origin", "https://a.test");
        let wants = |method| ("access-control-request-method", method);
        let sends = |names| ("access-control-request-headers", names);
        let named = cors(&["https://a.test"]);
        for (method, asked, refusal) in [
            ("OPTIONS", vec![site, wants("PUT"), sends("content-type,x-trace")], None),
            ("OPTIONS", vec![site, wants("PUT"), sends("X-Trace, x-other")], Some(Refusal::Headers)),
            ("OPTIONS", vec![site, wants("DELETE"), sends("x-other")], Some(Refusal::Method)),
            ("OPTIONS", vec![site], None),
            ("DELETE", vec![site], Some(Refusal::Method)),
            // Only a question may name another method than its own.
            ("DELETE", vec![site, wants("GET")], Some(Refusal::Method)),
        ] {
            let ruling = judged(&named, method, &asked);
            assert_eq!(ruling.map(|r| r.refusal), Some(refusal), "{method} {asked:?}");
        }
        let told = |cors: &Cors, method, asked: &[_]| judged(cors, method, asked).map(|r| r.headers).unwrap_or_default();
        let owned = |list: &[(&'static str, &str)]| list.iter().map(|(n, v)| (*n, (*v).to_owned())).collect::<Vec<_>>();
        let vary = "Origin, Access-Control-Request-Method, Access-Control-Request-Headers";
        let first = told(&named, "OPTIONS", &[site, wants("PUT"), sends("x-trace")]);
        let want = [
            ("Access-Control-Allow-Origin", "https://a.test"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Access-Control-Allow-Methods", "PUT"),
            ("Access-Control-Allow-Headers", "x-trace"),
            ("Access-Control-Max-Age", "60"),
            ("Vary", vary),
        ];
        assert_eq!(first, owned(&want));
        let all = told(&cors(&["*"]), "GET", &[site]);
        assert_eq!(all, owned(&[("Access-Control-Allow-Origin", "*"), ("Access-Control-Expose-Headers", "X-Total")]));
        assert_eq!(told(&named, "OPTIONS", &[site, wants("DELETE")]), owned(&[("Vary", vary)]));
    }
}
