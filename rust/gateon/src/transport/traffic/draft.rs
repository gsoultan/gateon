// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A request as a backend gets it, and its answer as the client does.

use std::borrow::Cow;

use kinetio_http::{Header, HeaderList, Method, Request, Version};

use super::reply::{Id, REQUEST_ID};
use crate::domain::balance::Backend;
use crate::domain::fields::Fields;
use crate::domain::forward;
use crate::domain::path::Path;
use crate::domain::policy::{Change, Changes};
use crate::transport::caller::{self, SESSIONS};
use crate::usecase::{Body, Control, Heading};

/// A request as it will be sent.
pub struct Draft<'a> {
    req: &'a Request<'a>,
    path: Path<'a>,
    pub(super) body: Body,
    pub(super) is_upgrade: bool,
    pub(super) is_secure: bool,
    pub(super) id: Id<'a>,
    /// Whether the bearer it brings is the gateway's own.
    has_credential: bool,
    client: std::net::IpAddr,
    changes: Vec<(&'a str, &'a Change)>,
    pub(super) answers: Vec<&'a Changes>,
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
            changes: Vec::new(),
            answers: Vec::new(),
        }
    }

    /// Its method.
    pub fn method(&self) -> &'a str {
        self.req.method().as_str()
    }

    /// Changes its headers.
    pub fn change(&mut self, changes: &'a Changes) {
        self.changes.extend(changes.iter().map(|(name, change)| (name.as_str(), change)));
    }

    /// Whether a header of the request is left as it was sent.
    fn is_kept(&self, header: &Header<'_>, connection: Option<&str>) -> bool {
        let name = header.name;
        let is_replaced = |(of, change): &(&str, &Change)| of.eq_ignore_ascii_case(name) && !matches!(change, Change::Add(_));
        !(name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("expect")
            || name.eq_ignore_ascii_case("content-length")
            || forward::is_hop(name, connection)
            || forward::is_vouched(name)
            || (self.has_credential && name.eq_ignore_ascii_case("authorization"))
            || self.changes.iter().any(is_replaced))
    }

    /// The path the backend is asked for.
    fn path<'b>(&'b self, backend: &'b Backend) -> [&'b str; 4] {
        let base = backend.target.base.strip_suffix('/').unwrap_or(&backend.target.base);
        let (mark, query) = self.req.query().map_or(("", ""), |query| ("?", query));
        [base, &self.path.sent, mark, query]
    }

    /// Goes through the headers of the request: a name, and its value in
    /// parts. Where the body ends is for each protocol to say.
    fn each(&self, put: &mut dyn FnMut(&str, &[&[u8]])) {
        let connection = self.req.header("connection");
        let mut hops = Vec::new();
        for header in self.req.headers().iter() {
            if header.name.eq_ignore_ascii_case("x-forwarded-for") {
                hops.extend([header.value, b", "]);
            }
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
        self.vouch(put, hops);
        for (name, change) in &self.changes {
            if let Change::Add(value) | Change::Set(value) = change {
                put(name, &[value.as_bytes()]);
            }
        }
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
    }

    /// How long the body is, as the client said.
    fn length(&self) -> Option<&str> {
        self.req.header("content-length").map(str::trim).filter(|_| self.body != Body::Chunked)
    }

    /// Whether a header of the backend's answer is passed on.
    pub fn keeps(&self, name: &str) -> bool {
        let is_replaced = |(of, change): &(String, Change)| of.eq_ignore_ascii_case(name) && !matches!(change, Change::Add(_));
        !name.eq_ignore_ascii_case(REQUEST_ID) && !self.answers.iter().any(|changes| changes.iter().any(is_replaced))
    }

    /// Adds what the gateway has to say to the answer.
    pub fn add_to(&self, headers: &mut HeaderList) {
        self.id.put(headers);
        for (name, change) in self.answers.iter().flat_map(|changes| changes.iter()) {
            if let Change::Add(value) | Change::Set(value) = change {
                // Both were judged when the middleware was read.
                let _ = headers.insert(name.clone(), value.clone());
            }
        }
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
        } else if let Some(length) = self.length() {
            put("Content-Length", &[length.as_bytes()]);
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
        if let Some(length) = self.length() {
            fields.push("content-length", &[length.as_bytes()]);
        }
        // gRPC servers ask for this: it says that what comes after the body
        // gets through.
        if self.req.header("te").is_some_and(|te| te.split(',').any(|one| one.trim().eq_ignore_ascii_case("trailers"))) {
            fields.push("te", &[b"trailers"]);
        }
        (self.path(backend).concat(), fields)
    }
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
        write(&draft, &Backend::new("http://b:81/base", Target::parse("http://b:81/base", Scheme::Http)?))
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
        let rest = [("x-forwarded-host", "a.example"), ("te", "trailers")];
        assert_eq!((path.as_str(), all), ("/base/a%2Fb?q=1", [&[("x-env", "1")], &client[..], &rest[..]].concat()));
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
