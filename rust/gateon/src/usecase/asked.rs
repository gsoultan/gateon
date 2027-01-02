// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Services that the gateway asks about a request before it goes on.

use std::time::Duration;

use beerus::Result;
use gateon_proto::v1;
use kinetio::time::timeout;
use kinetio_http::{HeaderList, StatusCode};

use super::files::Files;
use super::forward::{Body, Bounds, Forwarder, Gone, Heading, Passing, Sink};
use super::incoming::Incoming;
use super::plan::Pool;
use crate::domain::balance::Backend;
use crate::domain::fields::Fields;
use crate::domain::forward::Streams;
use crate::domain::policy::Url;

/// How long all of an answer may take.
const PATIENCE: Duration = Duration::from_secs(10);

/// One of them. Connections to it are kept, as those to a backend are.
#[derive(Debug)]
pub struct Asked {
    pool: Pool,
    /// What it is asked for.
    path: String,
}

/// A question: a method, headers and a body.
struct Question<'a> {
    method: &'a str,
    path: &'a str,
    headers: &'a [(String, String)],
    body: &'a [u8],
}

impl Heading for Question<'_> {
    fn write(&self, out: &mut Vec<u8>, backend: &Backend) {
        let authority = backend.target.authority();
        let length = self.body.len().to_string();
        for part in [self.method, " ", self.path, " HTTP/1.1\r\nHost: ", &authority, "\r\n"] {
            out.extend_from_slice(part.as_bytes());
        }
        for (name, value) in self.headers {
            for part in [name, ": ", value, "\r\n"] {
                out.extend_from_slice(part.as_bytes());
            }
        }
        if !self.body.is_empty() || !matches!(self.method, "GET" | "HEAD") {
            for part in ["Content-Length: ", &length, "\r\n"] {
                out.extend_from_slice(part.as_bytes());
            }
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(self.body);
    }

    /// They are asked over HTTP/1.1 only.
    fn fields(&self, _: &Backend) -> (String, Fields) {
        (self.path.to_owned(), Fields::new())
    }
}

/// An answer.
#[derive(Debug)]
pub struct Reply {
    /// Its status.
    pub status: StatusCode,
    /// Its headers.
    pub headers: HeaderList,
    /// Its body.
    pub body: Vec<u8>,
    most: usize,
}

impl Sink for Reply {
    fn begin(&mut self, status: StatusCode, headers: HeaderList, _: Option<u64>) {
        (self.status, self.headers) = (status, headers);
    }

    async fn write(&mut self, piece: &mut Vec<u8>) -> Result<(), Gone> {
        self.body.append(piece);
        if self.body.len() > self.most { Err(Gone) } else { Ok(()) }
    }
}

impl Asked {
    /// The one at `url`.
    ///
    /// # Errors
    /// When it cannot be asked.
    pub fn new(url: &Url, is_unverified: bool, files: &Files<'_>) -> Result<Self> {
        let scheme = if url.target.scheme == crate::domain::target::Scheme::Https { "https" } else { "http" };
        let target = v1::Target { url: format!("{scheme}://{}", url.target.authority()), weight: 1, ..v1::Target::default() };
        let tls = v1::TlsClientConfig { enabled: true, skip_verify: is_unverified, ..v1::TlsClientConfig::default() };
        let service = v1::Service { weighted_targets: vec![target], tls_client_config: Some(tls), ..v1::Service::default() };
        let rest = url.text.split_once("://").map_or("", |(_, rest)| rest);
        let path = rest.find(['/', '?']).and_then(|at| rest.get(at..)).unwrap_or("/");
        let path = if path.starts_with('/') { path.to_owned() } else { format!("/{path}") };
        Ok(Self { pool: Pool::read(&service.into(), (None, false), files, 0)?, path })
    }

    /// Asks. Asking twice is asking once, so a connection that turns out to
    /// be closed is no reason not to. Nothing comes back when it does not
    /// answer, or says more than `most` bytes.
    pub async fn ask(
        &self,
        forwarder: &Forwarder,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        most: usize,
    ) -> Option<Reply> {
        let question = Question { method, path: &self.path, headers, body };
        let method = if method == "HEAD" { "HEAD" } else { "GET" };
        let passing = Passing {
            method,
            body: Body::None,
            is_upgrade: false,
            head: &question,
            bounds: Bounds { answering: PATIENCE, streams: Streams::None },
            identity: None,
            client: None,
            listener: None,
        };
        let (mut reply, mut nothing) =
            (Reply { status: StatusCode::BAD_GATEWAY, headers: HeaderList::new(), body: Vec::new(), most }, Incoming::nothing());
        let asking = forwarder.pass(&self.pool, &passing, &mut nothing, &mut reply);
        timeout(PATIENCE, asking).await.ok()?.ok()?;
        Some(reply)
    }
}
