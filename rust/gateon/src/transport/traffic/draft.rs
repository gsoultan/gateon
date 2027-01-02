// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A request as a backend gets it, and its answer as the client does.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};

use kinetio_http::{Header, Method, Request, Version};

use super::reply::Id;
use crate::domain::balance::Backend;
use crate::domain::fields::Fields;
use crate::domain::fingerprint::{Shown, is_ja4, ja4h, joined};
use crate::domain::forward;
use crate::domain::network::neighbourhood;
use crate::domain::path::{Path, Refused};
use crate::domain::policy::{Change, Changes};
use crate::domain::source::class;
use crate::transport::caller::{self, SESSIONS};
use crate::usecase::{Body, Bounds, Control, Heading, Identity, Listener, Met, Passing, Pool, Who};

/// A request as it will be sent.
pub struct Draft<'a> {
    req: &'a Request<'a>,
    pub(super) path: Path<'a>,
    pub(super) body: Body,
    pub(super) is_upgrade: bool,
    pub(super) is_secure: bool,
    pub(super) id: Id<'a>,
    /// Whether the bearer it brings is the gateway's own.
    pub(super) has_credential: bool,
    pub(super) client: IpAddr,
    /// The query, if it is not the one that was sent.
    query: Option<String>,
    /// How long the body is.
    length: Option<u64>,
    /// Whether what comes after the body is asked for.
    has_trailers: bool,
    changes: Vec<(Cow<'a, str>, Cow<'a, Change>)>,
    /// Headers that only the gateway sends.
    claimed: Vec<Cow<'a, str>>,
}

impl<'a> Draft<'a> {
    /// As it came.
    pub fn new(req: &'a Request<'a>, path: Path<'a>, control: &Control) -> Self {
        let has = |name: &str| req.headers().iter().any(|h| h.name.eq_ignore_ascii_case(name));
        let body = match req.header("content-length").map(str::trim) {
            Some("0") => Body::None,
            Some(_) => Body::Sized,
            None if has("transfer-encoding") => Body::Chunked,
            // Nothing says over HTTP/2 that a body comes, until it comes.
            None if matches!(req.version(), Version::Http10 | Version::Http11) => Body::None,
            None if matches!(req.method(), Method::Get | Method::Head) => Body::None,
            None => Body::Chunked,
        };
        let is_upgrade = has("upgrade") && body == Body::None && req.header("connection").is_some_and(asks_to_upgrade);
        let bearer = req.header("authorization").and_then(|a| a.split_once(' ')).map(|(_, token)| token.trim());
        Self {
            req,
            path,
            body,
            is_upgrade,
            is_secure: false,
            id: Id::Ours(0),
            has_credential: bearer.is_some_and(|token| control.is_credential(token)),
            client: caller::address(req, control),
            query: None,
            length: req.header("content-length").and_then(|length| length.trim().parse().ok()).filter(|_| body != Body::Chunked),
            has_trailers: req.header("te").is_some_and(|te| te.split(',').any(|one| one.trim().eq_ignore_ascii_case("trailers"))),
            changes: Vec::new(),
            // Nothing behind sees what only this gateway could have said.
            claimed: req.headers().iter().filter_map(|h| control.withholds(h.name)).map(Cow::Borrowed).collect(),
        }
    }

    /// It on its way to a backend, whose answer has so long.
    pub fn passing<'b>(&'b self, pool: &Pool, bounds: Bounds, listener: Option<&'b dyn Listener>) -> Passing<'b> {
        // The port is that of whoever connected, which may be a proxy.
        let client = Some(SocketAddr::new(self.client, self.req.peer().map_or(0, |peer| peer.port())));
        let host = self.req.header("host").unwrap_or_default();
        let identity = pool.identity(host, |name| self.header(name));
        let (method, body, is_upgrade) = (self.method(), self.body, self.is_upgrade);
        Passing { method, body, is_upgrade, head: self, bounds, identity, client, listener }
    }

    /// Its method.
    pub fn method(&self) -> &'a str {
        self.req.method().as_str()
    }

    /// Changes its headers.
    pub fn change(&mut self, changes: &'a Changes) {
        self.changes.extend(changes.iter().map(|(name, change)| (Cow::Borrowed(name.as_str()), Cow::Borrowed(change))));
    }

    /// Changes one of its headers.
    pub fn set(&mut self, name: &'a str, change: Change) {
        self.changes.push((Cow::Borrowed(name), Cow::Owned(change)));
    }

    /// Changes one of its headers, and lets the client send none of that name
    /// or of one that some backends take for it.
    pub fn set_named(&mut self, name: impl Into<Cow<'a, str>>, change: Change) {
        let name = name.into();
        self.claimed.push(name.clone());
        self.changes.push((name, Cow::Owned(change)));
    }

    /// Lets the client send no header that says who the gateway is to these
    /// backends: only a middleware may.
    pub fn claim(&mut self, pool: Option<&Pool>) {
        let names = pool.into_iter().flat_map(|pool| pool.identities.iter()).filter_map(Identity::header);
        self.claimed.extend(names.map(|name| name.to_owned().into()));
    }

    /// Its headers as the middlewares have left them so far, and what the
    /// gateway says of the client instead of the client itself.
    pub fn headers(&self) -> Vec<(String, String)> {
        let mut all = Vec::new();
        let mut put = |name: &str, parts: &[&[u8]]| {
            all.push((name.to_owned(), String::from_utf8_lossy(&parts.concat()).into_owned()));
        };
        for header in self.req.headers().iter() {
            let is_kept = !header.name.eq_ignore_ascii_case("host") && !forward::is_vouched(header.name);
            if is_kept && !self.is_claimed(header.name) && !self.is_replaced(header.name, 0) {
                put(header.name, &[header.value]);
            }
        }
        self.vouch(&mut put, self.hops());
        self.changed(&mut put);
        all
    }

    /// The same for who is not the gateway: without the credentials of its
    /// dashboard.
    pub fn for_others(&self) -> Vec<(String, String)> {
        let mut all = self.headers();
        all.retain(|(name, _)| !(self.has_credential && name.eq_ignore_ascii_case("authorization")));
        for (_, value) in all.iter_mut().filter(|(name, _)| name.eq_ignore_ascii_case("cookie")) {
            if let Some(kept) = forward::without_session(value, &SESSIONS) {
                *value = kept;
            }
        }
        all
    }

    /// A header as the backend will see it, if it has one value.
    pub fn header(&self, name: &str) -> Option<&str> {
        let last = self.changes.iter().rev().find(|(of, change)| of.eq_ignore_ascii_case(name) && is_final(change));
        match last.map(|(_, change)| &**change) {
            Some(Change::Set(value)) => Some(value),
            Some(_) => None,
            None if self.is_claimed(name) => None,
            None => super::first(self.req, name),
        }
    }

    /// Sends it to another path.
    ///
    /// # Errors
    /// When that is no path a backend may be asked for.
    pub fn reroute(&mut self, to: &str) -> Result<(), Refused> {
        self.path = Path::made(to)?;
        Ok(())
    }

    /// The query that is sent.
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref().or_else(|| self.req.query())
    }

    /// Sends it with another query.
    pub fn requery(&mut self, to: String) {
        self.query = Some(to);
    }

    /// Its body is held, and so long.
    pub fn hold(&mut self, length: usize) {
        if self.body != Body::None {
            (self.body, self.length) = (Body::Sized, Some(length as u64));
        }
    }

    /// How long its body is, if that is known.
    pub fn length(&self) -> Option<u64> {
        self.length
    }

    /// Nobody knows how long its body is any more.
    pub fn stream(&mut self) {
        if self.body != Body::None {
            (self.body, self.length) = (Body::Chunked, None);
        }
    }

    /// Asks for what comes after the body.
    pub fn want_trailers(&mut self) {
        self.has_trailers = true;
    }

    /// Whether a header of the request is left as it was sent.
    fn is_kept(&self, header: &Header<'_>, connection: Option<&str>) -> bool {
        let name = header.name;
        !(name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("expect")
            || name.eq_ignore_ascii_case("content-length")
            || forward::is_hop(name, connection)
            || forward::is_vouched(name)
            || (self.has_credential && name.eq_ignore_ascii_case("authorization"))
            || self.is_claimed(name)
            || self.is_replaced(name, 0))
    }

    fn is_claimed(&self, name: &str) -> bool {
        self.claimed.iter().any(|claimed| forward::is_alike(claimed, name))
    }

    /// Who the client says it has come through.
    fn hops(&self) -> Vec<&[u8]> {
        let said = self.req.headers().iter().filter(|header| header.name.eq_ignore_ascii_case("x-forwarded-for"));
        said.flat_map(|header| [header.value, b", "]).collect()
    }

    /// What the middlewares send.
    fn changed(&self, put: &mut dyn FnMut(&str, &[&[u8]])) {
        for (at, (name, change)) in self.changes.iter().enumerate() {
            if let Change::Add(value) | Change::Set(value) = &**change
                && !self.is_replaced(name, at + 1)
            {
                put(name, &[value.as_bytes()]);
            }
        }
    }

    /// Whether what a header is before the change `from` is gone after all.
    fn is_replaced(&self, name: &str, from: usize) -> bool {
        self.changes.iter().skip(from).any(|(of, change)| of.eq_ignore_ascii_case(name) && is_final(change))
    }

    /// The path the backend is asked for.
    fn path<'b>(&'b self, backend: &'b Backend) -> [&'b str; 4] {
        let base = backend.target.base.strip_suffix('/').unwrap_or(&backend.target.base);
        let (mark, query) = self.query().map_or(("", ""), |query| ("?", query));
        [base, &self.path.sent, mark, query]
    }

    /// Goes through the headers of the request: a name, and its value in
    /// parts. Where the body ends is for each protocol to say.
    fn each(&self, put: &mut dyn FnMut(&str, &[&[u8]])) {
        let connection = self.req.header("connection");
        for header in self.req.headers().iter() {
            if !self.is_kept(&header, connection) {
                continue;
            }
            let mut value = Cow::Borrowed(header.value);
            if header.name.eq_ignore_ascii_case("cookie")
                && let Some(kept) = std::str::from_utf8(header.value).ok().and_then(|c| forward::without_session(c, &SESSIONS))
            {
                if kept.is_empty() {
                    continue;
                }
                value = Cow::Owned(kept.into_bytes());
            }
            put(header.name, &[&value]);
        }
        // What the operator sets goes before what the gateway says.
        self.vouch(
            &mut |name, parts| {
                if !self.is_replaced(name, 0) {
                    put(name, parts)
                }
            },
            self.hops(),
        );
        self.changed(put);
    }

    /// What the gateway knows of the client and the backend cannot.
    fn vouch<'b>(&'b self, put: &mut dyn FnMut(&str, &[&[u8]]), hops: Vec<&'b [u8]>) {
        let client = self.client.to_string();
        put("X-Real-Ip", &[client.as_bytes()]);
        let mut all: Vec<&[u8]> = hops;
        all.push(client.as_bytes());
        put("X-Forwarded-For", &all);
        put("X-Forwarded-Proto", &[if self.is_secure { b"https" } else { b"http" }]);
        if self.is_secure {
            put("X-Forwarded-Ssl", &[b"on"]);
        }
        if let Some(host) = self.req.header("host") {
            put("X-Forwarded-Host", &[host.as_bytes()]);
        }
        put("X-Gateon-Ja4", &[&ja4h(&shown(self.req))]);
    }
}

/// What is known of the client since its handshake, if it speaks TLS with this
/// gateway itself.
pub fn met<'a>(req: &Request<'a>) -> Option<&'a Met> {
    req.tls()?.mark()
}

/// The fingerprint of the client: of its TLS, and of its request.
pub fn print(req: &Request<'_>, control: &Control) -> String {
    joined(seen(req, control), &ja4h(&shown(req)))
}

/// What the client's TLS can be told by. Where a proxy in front that is
/// trusted ended that it is what this one says it saw, and nothing if it
/// does not: its own TLS is that of all clients. Anybody else who says it
/// would choose who they are, and so would a client whose header was added
/// to.
fn seen<'a>(req: &Request<'a>, control: &Control) -> Option<&'a str> {
    if !caller::is_by_proxy(req, control) {
        return met(req).map(|met| met.ja4.as_str());
    }
    let mut said = req.headers().iter().filter(|h| h.name.eq_ignore_ascii_case("x-ja4-fingerprint"));
    let only = said.next().filter(|_| said.next().is_none())?;
    std::str::from_utf8(only.value).ok().filter(|ja4| is_ja4(ja4))
}

/// Who a request is counted for where that is the clients of one build on one
/// network: the same few that share a block. `of_tls` is whether what is
/// known of their TLS counts.
pub fn build(req: &Request<'_>, control: &Control, client: IpAddr, of_tls: bool) -> Who {
    let http = ja4h(&looks(req, [b'0'; 2]));
    let all = joined(seen(req, control).filter(|_| of_tls), &http);
    Who::known_by(&format!("{}|{}", class(&all), neighbourhood(client)))
}

/// What the client can be told by.
fn shown<'a>(req: &Request<'a>) -> Shown<'a> {
    let is_agreed = met(req).is_some_and(|met| met.is_agreed);
    let protocol = match req.version() {
        Version::Http2 if is_agreed => *b"h2",
        Version::Http3 => *b"h3",
        Version::Http11 | Version::Http10 if is_agreed => *b"h1",
        _ => *b"00",
    };
    looks(req, protocol)
}

fn looks<'a>(req: &Request<'a>, protocol: [u8; 2]) -> Shown<'a> {
    let has = |name: &str| req.headers().iter().any(|h| h.name.eq_ignore_ascii_case(name));
    let version = match req.version() {
        Version::Http2 => *b"20",
        Version::Http3 => *b"30",
        Version::Http10 => *b"10",
        _ => *b"11",
    };
    Shown {
        method: req.method().as_str(),
        version,
        has_cookie: has("cookie"),
        has_referer: has("referer"),
        has_language: has("accept-language"),
        has_agent: has("user-agent"),
        protocol,
    }
}

impl Heading for Draft<'_> {
    fn write(&self, out: &mut Vec<u8>, backend: &Backend) {
        out.extend_from_slice(self.method().as_bytes());
        out.push(b' ');
        self.path(backend).iter().for_each(|part| out.extend_from_slice(part.as_bytes()));
        out.extend_from_slice(b" HTTP/1.1\r\n");
        let mut put = |name: &str, parts: &[&[u8]]| {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            parts.iter().for_each(|part| out.extend_from_slice(part));
            out.extend_from_slice(b"\r\n");
        };
        put("Host", &[backend.authority.as_bytes()]);
        self.each(&mut put);
        // Where the body ends is said here and nowhere else: a client that
        // named its length in `Connection` would have it left out.
        if self.body == Body::Chunked {
            put("Transfer-Encoding", &[b"chunked"]);
        } else if let Some(length) = self.length {
            put("Content-Length", &[length.to_string().as_bytes()]);
        }
        if let Some(protocol) = self.req.header("upgrade").filter(|_| self.is_upgrade) {
            put("Connection", &[b"Upgrade"]);
            put("Upgrade", &[protocol.as_bytes()]);
        }
        out.extend_from_slice(b"\r\n");
    }

    fn fields(&self, backend: &Backend) -> (String, Fields) {
        let mut fields = Fields::new();
        self.each(&mut |name, parts| fields.push(name, parts));
        if let Some(length) = self.length {
            fields.push("content-length", &[length.to_string().as_bytes()]);
        }
        // gRPC servers ask for this: it says that what comes after the body
        // gets through.
        if self.has_trailers {
            fields.push("te", &[b"trailers"]);
        }
        (self.path(backend).concat(), fields)
    }
}

/// Whether a change leaves nothing of what was there.
fn is_final(change: &Change) -> bool {
    !matches!(change, Change::Add(_))
}

fn asks_to_upgrade(connection: &str) -> bool {
    connection.split(',').any(|one| one.trim().eq_ignore_ascii_case("upgrade"))
}

#[cfg(test)]
mod tests {
    use beerus::Result;
    use kinetio_http::Headers;
    use kinetio_http_core::HeaderIndex;

    use super::*;
    use crate::domain::fail::invalid;
    use crate::domain::target::{Scheme, Target};
    use crate::scratch;
    use crate::usecase::object_tests::started;

    /// What a backend is sent for a request with these headers.
    fn sent(method: Method, headers: &[(&str, &str)], changes: &Changes) -> Result<String> {
        drafted(method, headers, changes, |draft, backend| {
            let mut out = Vec::new();
            draft.write(&mut out, backend);
            String::from_utf8(out).map_err(|e| invalid(e.to_string()))
        })
    }

    fn drafted<T>(
        method: Method,
        headers: &[(&str, &str)],
        changes: &Changes,
        write: impl FnOnce(&Draft<'_>, &Backend) -> Result<T>,
    ) -> Result<T> {
        let dir = scratch::Dir::new()?;
        let control = started(&dir)?;
        let (mut text, mut index) = (Vec::new(), Vec::new());
        for (name, value) in headers {
            let mut put = |part: &str| {
                let from = text.len() as u32;
                text.extend_from_slice(part.as_bytes());
                (from, text.len() as u32)
            };
            index.push(HeaderIndex::new(put(name), put(value)));
        }
        let req = Request::new(method, "/a%2Fb?q=1", Version::Http11, Headers::new(&text, &index), b"");
        let path = Path::read(req.path()).map_err(|e| invalid(format!("{e:?}")))?;
        let mut draft = Draft::new(&req, path, &control);
        draft.change(changes);
        write(&draft, &Backend::new("http://b:81/base", Target::parse("http://b:81/base", Scheme::Http)?, None))
    }

    #[test]
    fn a_body_ends_where_the_client_said_whatever_else_it_says() -> Result<()> {
        // A client that had its length taken for a header of the hop would
        // have its body read as the next request.
        let text =
            sent(Method::Post, &[("Content-Length", "5"), ("Connection", "content-length, x-hop"), ("X-Hop", "1")], &vec![])?;
        assert!(text.starts_with("POST /base/a%2Fb?q=1 HTTP/1.1\r\nHost: b:81\r\n"), "{text}");
        assert!(text.contains("\r\nContent-Length: 5\r\n") && !text.contains("X-Hop") && !text.contains("Connection"), "{text}");
        let text = sent(Method::Post, &[("Transfer-Encoding", "chunked"), ("connection", "Transfer-Encoding")], &vec![])?;
        assert!(text.matches("Transfer-Encoding").count() == 1 && !text.contains("Content-Length"), "{text}");
        Ok(())
    }

    #[test]
    fn a_backend_gets_the_same_over_http2_in_its_own_form() -> Result<()> {
        let headers =
            [("Host", "a.example"), ("TE", "trailers, gzip"), ("Transfer-Encoding", "chunked"), ("Upgrade", "x"), ("X-Env", "1")];
        let (path, fields) = drafted(Method::Post, &headers, &vec![], |draft, backend| Ok(draft.fields(backend)))?;
        let all: Vec<_> = fields.iter().collect();
        let client = [("x-real-ip", "0.0.0.0"), ("x-forwarded-for", "0.0.0.0"), ("x-forwarded-proto", "http")];
        let rest = [("x-forwarded-host", "a.example"), ("x-gateon-ja4", "po11nn0000_e3b0c44298fc"), ("te", "trailers")];
        assert_eq!((path.as_str(), all), ("/base/a%2Fb?q=1", [&[("x-env", "1")], &client[..], &rest[..]].concat()));
        Ok(())
    }

    #[test]
    fn no_client_says_what_only_a_proxy_can() -> Result<()> {
        let headers = [
            ("Host", "shop.example"),
            ("X-Original-URL", "/admin"),
            ("x_middleware_subrequest", "middleware:1"),
            ("X.HTTP.Method-Override", "DELETE"),
            ("X-Original-Price", "5"),
        ];
        let text = sent(Method::Post, &headers, &vec![])?;
        for gone in ["/admin", "middleware:1", "DELETE"] {
            assert!(!text.contains(gone), "{gone}: {text}");
        }
        assert!(text.contains("\r\nX-Original-Price: 5\r\n"), "{text}");
        // Nor do those learn it that are asked about the request.
        drafted(Method::Post, &headers, &vec![], |draft, _| {
            assert!(!draft.for_others().iter().any(|(_, value)| value == "/admin" || value == "DELETE"));
            assert!(draft.header("X-Original-Url").is_none() && draft.header("X-Original-Price") == Some("5"));
            Ok(())
        })?;
        // What the operator says is the gateway's.
        let changes = vec![("X-Original-URL".to_owned(), Change::Set("/shop".into()))];
        let text = sent(Method::Get, &headers, &changes)?;
        assert!(text.contains("X-Original-URL: /shop") && !text.contains("/admin"), "{text}");
        Ok(())
    }

    #[test]
    fn what_the_gateway_vouches_for_is_its_own() -> Result<()> {
        let headers = [
            ("Host", "shop.example"),
            ("X-Real-IP", "6.6.6.6"),
            ("X_Real_IP", "6.6.6.6"),
            ("X-Forwarded-Host", "evil.example"),
            ("Cookie", "a=1; gateon_session=secret; b=2"),
            ("X-Env", "client"),
        ];
        let changes = vec![("x-env".to_owned(), Change::Set("prod".into()))];
        let text = sent(Method::Get, &headers, &changes)?;
        for gone in ["6.6.6.6", "evil.example", "secret", "client"] {
            assert!(!text.contains(gone), "{gone}: {text}");
        }
        for kept in ["X-Forwarded-Host: shop.example", "Cookie: a=1; b=2", "x-env: prod"] {
            assert!(text.contains(&format!("\r\n{kept}\r\n")), "{kept}: {text}");
        }
        Ok(())
    }
}
