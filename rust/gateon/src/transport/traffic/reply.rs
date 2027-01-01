// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway answers itself.

use kinetio_http::json::ToJson;
use kinetio_http::stream::ResponseWriter;
use kinetio_http::{HeaderList, Request, StatusCode};

use super::first;

/// What a request is called.
pub const REQUEST_ID: &str = "X-Request-Id";

/// What a request is called in every log on its way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Id<'a> {
    /// The gateway's name for it.
    Ours(u64),
    /// The client's.
    Theirs(&'a str),
}

/// The longest name of a client's that is used.
const LONGEST_ID: usize = 128;

impl<'a> Id<'a> {
    /// The client's own name for a request, when it is one that can stand in
    /// a log, or else `ours`.
    pub fn of(req: &Request<'a>, ours: impl FnOnce() -> u64) -> Self {
        let is_plain = |id: &&str| {
            (1..=LONGEST_ID).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:/+=".contains(&b))
        };
        first(req, REQUEST_ID).filter(is_plain).map_or_else(|| Self::Ours(ours()), Self::Theirs)
    }

    /// Adds it to an answer.
    pub fn put(self, headers: &mut HeaderList) {
        // It is made of what a header can hold.
        let _ = headers.insert_fmt(REQUEST_ID, format_args!("{self}"));
    }

    /// The headers of an answer that has no others.
    pub fn headers(self) -> HeaderList {
        let mut headers = HeaderList::new();
        self.put(&mut headers);
        headers
    }
}

impl std::fmt::Display for Id<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ours(id) => write!(f, "{id:016x}"),
            Self::Theirs(id) => f.write_str(id),
        }
    }
}

/// Says something in the gateway's own words.
pub async fn say(mut answer: ResponseWriter, id: Id<'_>, status: StatusCode, text: &'static str) {
    let mut headers = id.headers();
    for (name, value) in [("Content-Type", "text/plain; charset=utf-8"), ("X-Content-Type-Options", "nosniff")] {
        let _ = headers.insert(name, value);
    }
    answer.send_sized_head(status, headers, text.len() as u64);
    // Whoever has gone does not hear it.
    if answer.write(text.as_bytes()).await.is_ok() {
        answer.finish(None);
    }
}

/// Says nothing but how it is.
pub fn silent(answer: ResponseWriter, id: Id<'_>, status: StatusCode) {
    answer.respond(status, id.headers());
}

/// Refuses a request, in JSON that says why and what it is called.
pub async fn refuse(mut answer: ResponseWriter, id: Id<'_>, status: StatusCode, why: &str) {
    let mut headers = id.headers();
    for (name, value) in [("Content-Type", "application/json; charset=utf-8"), ("X-Content-Type-Options", "nosniff")] {
        let _ = headers.insert(name, value);
    }
    let mut body = Vec::with_capacity(128);
    for (before, value) in [("{\"error\":", why), (",\"message\":", why), (",\"request_id\":", &id.to_string())] {
        body.extend_from_slice(before.as_bytes());
        value.write_json(&mut body);
    }
    body.extend_from_slice(b"}\n");
    answer.send_sized_head(status, headers, body.len() as u64);
    if answer.write(&body).await.is_ok() {
        answer.finish(None);
    }
}
