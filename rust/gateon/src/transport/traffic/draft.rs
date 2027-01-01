// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A request as a backend gets it, and its answer as the client does.

use std::borrow::Cow;

use kinetio_http::{Header, HeaderList, Method, Request, Version};

use super::reply::{Id, REQUEST_ID};
use crate::domain::balance::Backend;
use crate::domain::forward;
use crate::domain::path::Path;
use crate::domain::policy::{Change, Changes};
use crate::transport::caller::{self, SESSIONS};
use crate::usecase::{Body, Control};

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

    /// Writes the head of the request for a backend.
    pub fn write(&self, out: &mut Vec<u8>, backend: &Backend) {
        let mut put = |parts: &[&[u8]]| parts.iter().for_each(|part| out.extend_from_slice(part));
        let base = backend.target.base.strip_suffix('/').unwrap_or(&backend.target.base);
        put(&[self.req.method().as_str().as_bytes(), b" ", base.as_bytes(), self.path.sent.as_bytes()]);
        if let Some(query) = self.req.query() {
            put(&[b"?", query.as_bytes()]);
        }
        put(&[b" HTTP/1.1\r\nHost: ", backend.authority.as_bytes(), b"\r\n"]);
        let connection = self.req.header("connection");
        let mut hops = Vec::new();
        for header in self.req.headers().iter() {
            if header.name.eq_ignore_ascii_case("x-forwarded-for") {
                hops.push(header.value);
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
            put(&[header.name.as_bytes(), b": ", &value, b"\r\n"]);
        }
        self.vouch(out, &hops);
        self.end(out);
    }

    /// What the gateway knows of the client and the backend cannot.
    fn vouch(&self, out: &mut Vec<u8>, hops: &[&[u8]]) {
        let mut put = |parts: &[&[u8]]| parts.iter().for_each(|part| out.extend_from_slice(part));
        let client = self.client.to_string();
        put(&[b"X-Real-Ip: ", client.as_bytes(), b"\r\nX-Forwarded-For: "]);
        hops.iter().for_each(|hop| put(&[hop, b", "]));
        put(&[client.as_bytes(), b"\r\nX-Forwarded-Proto: "]);
        put(&[if self.is_secure { b"https\r\nX-Forwarded-Ssl: on\r\n" } else { b"http\r\n" }]);
        if let Some(host) = self.req.header("host") {
            put(&[b"X-Forwarded-Host: ", host.as_bytes(), b"\r\n"]);
        }
    }

    /// The headers the route adds, and where the head ends.
    fn end(&self, out: &mut Vec<u8>) {
        let mut put = |parts: &[&[u8]]| parts.iter().for_each(|part| out.extend_from_slice(part));
        for (name, change) in &self.changes {
            if let Change::Add(value) | Change::Set(value) = change {
                put(&[name.as_bytes(), b": ", value.as_bytes(), b"\r\n"]);
            }
        }
        // Where the body ends is said here and nowhere else: a client that
        // named its length in `Connection` would have it left out.
        match self.body {
            Body::Chunked => put(&[b"Transfer-Encoding: chunked\r\n"]),
            Body::Sized | Body::None => {
                if let Some(length) = self.req.header("content-length") {
                    put(&[b"Content-Length: ", length.trim().as_bytes(), b"\r\n"]);
                }
            }
        }
        if let Some(protocol) = self.req.header("upgrade").filter(|_| self.is_upgrade) {
            put(&[b"Connection: Upgrade\r\nUpgrade: ", protocol.as_bytes(), b"\r\n"]);
        }
        put(&[b"\r\n"]);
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
        let mut out = Vec::new();
        draft.write(&mut out, &Backend::new("http://b:81/base", Target::parse("http://b:81/base", Scheme::Http)?));
        String::from_utf8(out).map_err(|e| invalid(e.to_string()))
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
