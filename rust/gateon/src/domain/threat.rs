// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What was found out about a request, as it is kept for the dashboard.

use std::borrow::Cow;
use std::net::IpAddr;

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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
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
