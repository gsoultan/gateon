// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What was found out about a request, as it is kept for the dashboard.

use std::borrow::Cow;
use std::net::IpAddr;

use kinetio_http::json::{FromJson, ToJson};

use super::redact;

/// How bad it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// It may well be a mistake.
    #[default]
    Low,
    /// It is odd.
    Medium,
    /// It is an attack.
    High,
    /// It is one that would have got somewhere.
    Critical,
}

impl Severity {
    /// What the dashboard calls it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// What was done about it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    /// It was written down.
    #[default]
    Detected,
    /// It was refused.
    Blocked,
    /// It was taken out of an answer.
    Redacted,
}

impl Outcome {
    /// What the dashboard calls it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Detected => "detected",
            Self::Blocked => BLOCKED,
            Self::Redacted => "redacted",
        }
    }
}

/// The name of what was refused.
pub const BLOCKED: &str = "blocked";

/// What was found.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Finding {
    /// What kind it is, in a word.
    pub kind: Cow<'static, str>,
    /// The family of that.
    pub category: Cow<'static, str>,
    /// How bad it is.
    pub severity: Severity,
    /// The same as a number, up to 100.
    pub score: f64,
    /// What it is, for a person.
    pub details: String,
    /// What to do about it, for a person.
    pub advice: Cow<'static, str>,
    /// The rules that matched.
    pub rules: Vec<u32>,
    /// What was done.
    pub outcome: Outcome,
    /// Whether it is the backend's doing, and nobody's who sent a request.
    pub is_of_backend: bool,
    /// What the rules would have to leave alone for this to pass.
    pub place: Option<Place>,
    /// The country it came from, where that is what was found.
    pub country: Option<[u8; 2]>,
}

/// Where rules matched, as narrow as can be.
#[derive(Clone, Debug, Default, PartialEq, Eq, ToJson, FromJson)]
pub struct Place {
    /// The path of the request.
    pub path: String,
    /// What matched in it.
    pub fields: Vec<Field>,
}

/// A rule, and a field that it matched in.
#[derive(Clone, Debug, Default, PartialEq, Eq, ToJson, FromJson)]
pub struct Field {
    /// The rule.
    pub rule: u32,
    /// The field; none is the address as a whole, or a body without fields.
    pub name: String,
}

/// The longest path, and name of a field, that a place has.
const LONGEST: (usize, usize) = (1_024, 256);
/// The most fields of one.
const FIELDS: usize = 64;

impl Place {
    /// One for `fields` of `path`. There is none when it could not be told
    /// again: a path that may hold a credential is not kept, and one that
    /// ends with a star stands for all that begin like it, which whoever
    /// sends it must not be able to choose.
    pub fn of(path: &[u8], fields: impl Iterator<Item = (u32, Vec<u8>)>) -> Option<Self> {
        let path = std::str::from_utf8(path).ok().filter(|path| path.len() <= LONGEST.0 && is_plain(path))?;
        let mut all: Vec<Field> = Vec::new();
        for (rule, name) in fields {
            let name = String::from_utf8(name).ok().filter(|name| name.len() <= LONGEST.1 && !name.contains('\0'))?;
            let field = Field { rule, name };
            if all.len() < FIELDS && !all.contains(&field) {
                all.push(field);
            }
        }
        let is_kept = !all.is_empty() && !path.ends_with('*') && redact::text(path) == path;
        is_kept.then(|| Self { path: path.to_owned(), fields: all })
    }
}

fn is_plain(path: &str) -> bool {
    path.starts_with('/') && !path.contains(char::is_control)
}

/// What was found, and in which request.
#[derive(Clone, Debug)]
pub struct Sighting {
    /// What it was.
    pub finding: Finding,
    /// Who sent the request; nobody when that says nothing.
    pub client: Option<IpAddr>,
    /// What it looked like: its JA4H, if that is known.
    pub print: String,
    /// The route it was for.
    pub route: String,
    /// The request's method.
    pub method: String,
    /// What was asked for, as it was sent.
    pub uri: String,
    /// What the client says to be.
    pub agent: String,
    /// The request's headers, a line for each.
    pub headers: String,
    /// How good the client was, from 0 to 100.
    pub reputation: f64,
    /// Microseconds since 1970.
    pub at: i64,
}

/// The first `most` bytes of `text` at the most, which can be stored.
pub fn short(text: &str, most: usize) -> String {
    text.get(..text.floor_char_boundary(most)).unwrap_or_default().replace('\0', "\u{fffd}")
}
