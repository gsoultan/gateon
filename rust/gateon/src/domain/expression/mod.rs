// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The expressions a `policy` is written in: the Common Expression Language,
//! without times and byte strings, over one request and who sent it.
//!
//! An expression is read once and refused when it is saved if it could never
//! work. Working it out takes a bounded number of steps.

mod run;
mod tree;
mod value;
mod words;

use beerus::httpx::percent_decode;

use self::run::{Read, Run};
use self::tree::Node;
use self::value::Val;
use super::claims::Claims;

/// Why there is no answer.
pub type Fault = &'static str;
/// Names, and what is under each.
pub type Fields = Vec<(String, Vec<String>)>;

/// What an expression is about.
pub struct Sight<'a> {
    /// The method.
    pub method: &'a str,
    /// The path, decoded.
    pub path: &'a str,
    /// The host.
    pub host: &'a str,
    /// The query as it was sent.
    pub query: &'a str,
    /// The headers, read when they are asked for.
    pub headers: &'a dyn Fn() -> Vec<(String, String)>,
    /// Who sent it.
    pub auth: Option<&'a Claims>,
    read: Read,
}

impl<'a> Sight<'a> {
    /// A request with nothing but these.
    pub fn new(method: &'a str, path: &'a str, headers: &'a dyn Fn() -> Vec<(String, String)>) -> Self {
        Self { method, path, host: "", query: "", headers, auth: None, read: Read::default() }
    }
}

/// An expression that was read.
#[derive(Clone, Debug)]
pub struct Expression(Node);

impl Expression {
    /// Reads one.
    ///
    /// # Errors
    /// What is wrong with it, for who wrote it.
    pub fn read(text: &str) -> Result<Self, String> {
        tree::read(text).map(Self)
    }

    /// What it says of a request, in at most so many steps; nothing when it
    /// says neither yes nor no.
    ///
    /// # Errors
    /// Why it could not be worked out.
    pub fn is_met(&self, sight: &Sight<'_>, steps: u64) -> Result<Option<bool>, Fault> {
        let found = Run::new(sight, steps).value(&self.0, &mut Vec::new())?;
        Ok(if let Val::Bool(is) = found { Some(is) } else { None })
    }
}

/// Puts what is under one name together. Names are the same in any case.
fn grouped(all: Vec<(String, String)>) -> Fields {
    let mut fields = Fields::new();
    for (name, value) in all {
        match fields.iter_mut().find(|(of, _)| of.eq_ignore_ascii_case(&name)) {
            Some((_, values)) => values.push(value),
            None => fields.push((name, vec![value])),
        }
    }
    fields
}

/// The parameters of a query. One that is not encoded properly is taken as
/// it was sent: a rule that looks for something has to see it.
fn parameters(query: &str) -> Fields {
    let decoded = |text: &str| percent_decode(text, true).map_or_else(|| text.to_owned(), Into::into);
    let mut all: Vec<(String, String)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(name, value)| (decoded(name), decoded(value)))
        .collect();
    // There can be thousands: brought together, each is looked at once.
    all.sort_by(|(a, _), (b, _)| a.cmp(b));
    let mut fields = Fields::new();
    for (name, value) in all {
        match fields.last_mut() {
            Some((of, values)) if *of == name => values.push(value),
            _ => fields.push((name, vec![value])),
        }
    }
    fields
}

#[cfg(test)]
mod tests;
