// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which hosts get a certificate without anybody adding one, and how they
//! are shown to be ours: by an answer at a path of theirs (HTTP-01 of
//! RFC 8555), or in a handshake (TLS-ALPN-01 of RFC 8737).

use std::collections::BTreeSet;

use aws_lc_rs::digest::{SHA256, digest};
use data_encoding::HEXLOWER;
use gateon_proto::v1::{self, TlsConfig};

use super::publish::{host_name, zones};
use super::rule::is_host;

/// Where the authority looks.
const PLACE: &str = "/.well-known/acme-challenge/";
/// The longest token there is an answer to. An authority's has 43
/// characters.
const LONGEST: usize = 128;

/// The hosts that want one: those of the routes that ask for it, by name,
/// and the domains of the settings when they ask for it. Nobody gets one by
/// visiting a name: a stranger could use up what the authority signs in a
/// week. So a route for every host of a domain has one for each host that
/// the settings list, and no other.
pub fn wanted<'a>(routes: impl Iterator<Item = (&'a v1::Route, Option<&'a str>)>, settings: &TlsConfig) -> BTreeSet<String> {
    let listed: Vec<String> = settings.domains.iter().map(|host| host_name(host)).collect();
    let mut all = BTreeSet::new();
    for (route, host) in routes {
        let asks = route.tls.as_ref().is_some_and(|tls| tls.acme_enabled && tls.certificate_ids.is_empty());
        let Some(host) = host.filter(|_| asks) else { continue };
        if host.contains('*') {
            all.extend(listed.iter().filter(|one| is_host(host, one)).cloned());
        } else {
            all.insert(host_name(host));
        }
    }
    if settings.acme.as_ref().is_some_and(|acme| acme.enabled) && settings.certificates.is_empty() {
        all.extend(listed);
    }
    all.retain(|host| !zones(host).is_empty());
    all
}

/// How a host is shown to be ours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// By an answer at a path of it, without TLS.
    Path,
    /// By what it presents in a handshake.
    Handshake,
}

impl Way {
    /// The one a setting names; the usual one when it names none.
    pub fn named(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "http" => Some(Self::Path),
            "tls-alpn" => Some(Self::Handshake),
            _ => None,
        }
    }
}

/// What the certificate for `host` is stored as. Every gateway on the
/// database calls it the same, so that there is one.
pub fn id(host: &str) -> String {
    let all = HEXLOWER.encode(digest(&SHA256, host.as_bytes()).as_ref());
    format!("http-{}", all.get(..32).unwrap_or_default())
}

/// The token an authority asks about at `path`.
pub fn token(path: &str) -> Option<&str> {
    let token = path.strip_prefix(PLACE)?;
    let is_one = (1..=LONGEST).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
    is_one.then_some(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(asks: bool, ids: &[&str]) -> v1::Route {
        let ids = ids.iter().map(|id| (*id).to_owned()).collect();
        let tls = v1::RouteTLSConfig { acme_enabled: asks, certificate_ids: ids, ..v1::RouteTLSConfig::default() };
        v1::Route { tls: Some(tls), ..v1::Route::default() }
    }

    #[test]
    fn only_hosts_somebody_named_get_one() {
        let (asks, has, silent) = (route(true, &[]), route(true, &["c"]), route(false, &[]));
        let routes = [
            (&asks, Some("A.example.com")),
            (&asks, Some("*.b.example.com")),
            (&asks, Some("localhost")),
            (&asks, Some("192.0.2.1")),
            (&asks, None),
            (&has, Some("c.example.com")),
            (&silent, Some("d.example.com")),
        ];
        let listed = ["x.b.example.com", "b.example.com", "e.example.com."].map(str::to_owned).to_vec();
        let mut settings = TlsConfig { domains: listed, ..TlsConfig::default() };
        let all = |settings: &TlsConfig| wanted(routes.iter().copied(), settings).into_iter().collect::<Vec<_>>();
        assert_eq!(all(&settings), ["a.example.com", "x.b.example.com"]);
        settings.acme = Some(v1::AcmeConfig { enabled: true, ..v1::AcmeConfig::default() });
        assert_eq!(all(&settings), ["a.example.com", "b.example.com", "e.example.com", "x.b.example.com"]);
        settings.certificates.push(v1::Certificate::default());
        assert_eq!(all(&settings), ["a.example.com", "x.b.example.com"], "there are certificates for everybody else");
    }

    #[test]
    fn a_way_is_one_there_is() {
        assert!(["", "http", " HTTP "].iter().all(|name| Way::named(name) == Some(Way::Path)));
        assert_eq!(Way::named("TLS-ALPN"), Some(Way::Handshake));
        assert!(["dns", "tls-alpn-01", "x"].iter().all(|name| Way::named(name).is_none()));
    }

    #[test]
    fn a_token_is_one_and_no_path() {
        assert_eq!(token("/.well-known/acme-challenge/aZ0-_"), Some("aZ0-_"));
        let long = format!("{PLACE}{}", "a".repeat(LONGEST + 1));
        for path in ["/", PLACE, "/.well-known/acme-challenge/a/b", "/.well-known/acme-challenge/a.b", "/x", &long] {
            assert_eq!(token(path), None, "{path}");
        }
        assert!(id("a.example.com").len() == 37 && id("a.example.com") != id("b.example.com"));
    }
}
