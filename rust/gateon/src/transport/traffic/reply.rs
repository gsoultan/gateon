// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gateway answers itself.

use std::borrow::Cow;

use kinetio_http::json::ToJson;
use kinetio_http::{HeaderList, Request, StatusCode};

use super::filter::Place;
use super::first;
use crate::domain::cause::Cause;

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
}

impl std::fmt::Display for Id<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ours(id) => write!(f, "{id:016x}"),
            Self::Theirs(id) => f.write_str(id),
        }
    }
}

/// An answer of the gateway's own.
#[derive(Debug)]
pub struct Said {
    /// Its status.
    pub status: StatusCode,
    /// Its headers, without the request's name.
    pub headers: HeaderList,
    /// Its body.
    pub body: Cow<'static, [u8]>,
    /// Where it is one of those that have no end.
    pub drip: Option<Place>,
    /// Why it is said, if it is no answer to what was asked.
    pub cause: Option<Cause>,
}

const NO_SNIFFING: (&str, &str) = ("X-Content-Type-Options", "nosniff");

impl Said {
    /// Nothing but how it is.
    pub fn nothing(status: StatusCode) -> Self {
        Self { status, headers: HeaderList::new(), body: Cow::Borrowed(b""), drip: None, cause: None }
    }

    /// Something in the gateway's own words.
    pub fn text(status: StatusCode, text: impl Into<Cow<'static, str>>) -> Self {
        let body = match text.into() {
            Cow::Borrowed(text) => Cow::Borrowed(text.as_bytes()),
            Cow::Owned(text) => Cow::Owned(text.into_bytes()),
        };
        Self { body, ..Self::nothing(status) }
            .with("Content-Type", "text/plain; charset=utf-8")
            .with(NO_SNIFFING.0, NO_SNIFFING.1)
    }

    /// A refusal, in JSON that says why and what the request is called.
    pub fn json(status: StatusCode, id: Id<'_>, why: &str) -> Self {
        let mut body = Vec::with_capacity(128);
        for (before, value) in [("{\"error\":", why), (",\"message\":", why), (",\"request_id\":", &id.to_string())] {
            body.extend_from_slice(before.as_bytes());
            value.write_json(&mut body);
        }
        body.extend_from_slice(b"}\n");
        Self { body: Cow::Owned(body), ..Self::nothing(status) }
            .with("Content-Type", "application/json; charset=utf-8")
            .with(NO_SNIFFING.0, NO_SNIFFING.1)
    }

    /// For this reason.
    pub fn because(self, cause: Cause) -> Self {
        Self { cause: Some(cause), ..self }
    }

    /// With a header. One that cannot be sent is left out.
    pub fn with(mut self, name: &'static str, value: impl Into<Cow<'static, str>>) -> Self {
        let _ = self.headers.insert(name, value.into());
        self
    }
}
