// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reading a middleware's settings, which are all text.
//!
//! A setting left blank is not set. One that cannot be read is refused, and
//! so is one nothing reads: kept, the dashboard would show what the gateway
//! does not do.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Display;
use std::ops::RangeBounds;
use std::str::FromStr;
use std::time::Duration;

use beerus::{Error, Result};
use regex::{Regex, RegexBuilder};

use super::super::fail::invalid;
use super::super::network::Network;
use super::super::target::{Scheme, Target};
use super::super::withheld::is_reference;

/// Room for a compiled pattern: an operator's, on every request.
const PATTERN: usize = 1 << 20;

/// A value nobody reads back, or the name of one that is kept elsewhere.
#[derive(Clone, PartialEq, Eq)]
pub enum Secret {
    /// As it was entered.
    Value(String),
    /// Such as `$env:NAME`.
    Reference(String),
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret")
    }
}

/// An address the gateway sends requests to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    /// As it was entered.
    pub text: String,
    /// Where that is.
    pub target: Target,
}

impl Url {
    /// Reads an address.
    ///
    /// # Errors
    /// When it is not a whole one.
    pub fn parse(text: &str) -> Result<Self> {
        let is_http = ["http://", "https://"].iter().any(|s| text.get(..s.len()).is_some_and(|t| t.eq_ignore_ascii_case(s)));
        if !is_http || text.contains('#') {
            return Err(invalid(format!("{text:?} is not a whole http or https address")));
        }
        let target = Target::parse(text.split('?').next().unwrap_or_default(), Scheme::Https)?;
        Ok(Self { text: text.to_owned(), target })
    }
}

/// A middleware's settings while they are read.
pub struct Fields<'a> {
    config: &'a HashMap<String, String>,
    read: RefCell<BTreeSet<&'a str>>,
}

impl<'a> Fields<'a> {
    /// None read yet.
    pub fn new(config: &'a HashMap<String, String>) -> Self {
        Self { config, read: RefCell::default() }
    }

    fn raw(&self, name: &str) -> &'a str {
        let Some((name, value)) = self.config.get_key_value(name) else { return "" };
        self.read.borrow_mut().insert(name);
        value
    }

    /// The text, without the space around it; empty when it is not set.
    pub fn text(&self, name: &str) -> &'a str {
        self.raw(name).trim()
    }

    /// The text with the space around it, where that may be meant.
    pub fn exactly(&self, name: &str) -> Option<String> {
        Some(self.raw(name)).filter(|v| !v.is_empty()).map(str::to_owned)
    }

    /// A secret of at least so many bytes. How long one is that is kept
    /// elsewhere shows when it is fetched.
    pub fn secret(&self, name: &str, least: usize) -> Result<Option<Secret>> {
        let value = self.raw(name);
        if is_reference(value) {
            return Ok(Some(Secret::Reference(value.trim().to_owned())));
        }
        if value.trim().is_empty() {
            return Ok(None);
        }
        if value.len() < least {
            return Err(invalid(format!("{name}: a secret of at least {least} bytes is needed")));
        }
        Ok(Some(Secret::Value(value.to_owned())))
    }

    /// What is between the commas.
    pub fn list(&self, name: &str) -> Vec<String> {
        self.text(name).split(',').map(str::trim).filter(|item| !item.is_empty()).map(str::to_owned).collect()
    }

    /// A yes or a no.
    pub fn flag(&self, name: &str, usual: bool) -> Result<bool> {
        self.switch(name).map(|set| set.unwrap_or(usual))
    }

    /// A yes or a no, when it is set.
    pub fn switch(&self, name: &str) -> Result<Option<bool>> {
        match self.text(name).to_ascii_lowercase().as_str() {
            "" => Ok(None),
            "true" | "t" | "1" => Ok(Some(true)),
            "false" | "f" | "0" => Ok(Some(false)),
            _ => Err(self.refuse(name, "is neither true nor false")),
        }
    }

    /// A number in `range`, when it is set.
    pub fn number<T: FromStr + PartialOrd + Display>(&self, name: &str, range: impl RangeBounds<T>) -> Result<Option<T>> {
        let text = self.text(name);
        if text.is_empty() {
            return Ok(None);
        }
        let number = text.parse::<T>().map_err(|_| self.refuse(name, "is not such a number"))?;
        if range.contains(&number) { Ok(Some(number)) } else { Err(self.refuse(name, "is out of its range")) }
    }

    /// A time such as `1m30s` or `250ms`, when it is set.
    pub fn time(&self, name: &str) -> Result<Option<Duration>> {
        let text = self.text(name);
        if text.is_empty() {
            return Ok(None);
        }
        match duration(text) {
            Some(time) if !time.is_zero() => Ok(Some(time)),
            _ => Err(self.refuse(name, "is not a time above zero with its unit, such as 30s or 1m30s")),
        }
    }

    /// A regular expression, when it is set.
    pub fn pattern(&self, name: &str) -> Result<Option<Regex>> {
        let text = self.raw(name);
        if text.is_empty() {
            return Ok(None);
        }
        let pattern = RegexBuilder::new(text).size_limit(PATTERN).build();
        pattern.map(Some).map_err(|e| {
            // It draws the expression over several lines, and says in the
            // last one what is wrong.
            let drawn = e.to_string();
            let why = drawn.lines().last().unwrap_or_default().trim_start_matches("error: ");
            self.refuse(name, &format!("is no regular expression: {why}"))
        })
    }

    /// One of a few words, when it is set.
    pub fn one_of<T: Copy>(&self, name: &str, words: &[(&str, T)]) -> Result<Option<T>> {
        let text = self.text(name).to_ascii_lowercase();
        if text.is_empty() {
            return Ok(None);
        }
        let known = || words.iter().map(|(word, _)| *word).collect::<Vec<_>>().join(", ");
        let found = words.iter().find(|(word, _)| *word == text).map(|(_, value)| *value);
        found.map(Some).ok_or_else(|| self.refuse(name, &format!("is none of {}", known())))
    }

    /// Addresses and networks.
    pub fn networks(&self, name: &str) -> Result<Vec<Network>> {
        let read = |item: String| {
            Network::parse(&item).ok_or_else(|| invalid(format!("{name}: {item:?} is neither an address nor a network")))
        };
        self.list(name).into_iter().map(read).collect()
    }

    /// Names of headers.
    pub fn headers(&self, name: &str) -> Result<Vec<String>> {
        let list = self.list(name);
        match list.iter().find(|item| *item != "*" && !is_token(item)) {
            Some(item) => Err(invalid(format!("{name}: {item:?} is no name of a header"))),
            None => Ok(list),
        }
    }

    /// Methods, in the capitals they have.
    pub fn methods(&self, name: &str) -> Result<Vec<String>> {
        let list: Vec<String> = self.list(name).iter().map(|method| method.to_ascii_uppercase()).collect();
        match list.iter().find(|item| !is_token(item)) {
            Some(item) => Err(invalid(format!("{name}: {item:?} is no method"))),
            None => Ok(list),
        }
    }

    /// Where the gateway itself sends requests, when it is set.
    pub fn url(&self, name: &str) -> Result<Option<Url>> {
        let text = self.text(name);
        if text.is_empty() {
            return Ok(None);
        }
        Url::parse(text).map(Some).map_err(|e| invalid(format!("{name}: {}", e.message)))
    }

    /// The settings whose names start so, by what follows, in order.
    pub fn named(&self, prefix: &str) -> Vec<(&'a str, &'a str)> {
        let mut found: Vec<(&str, &str)> = Vec::new();
        for (name, value) in self.config {
            if let Some(rest) = name.strip_prefix(prefix) {
                self.read.borrow_mut().insert(name);
                found.push((rest, value));
            }
        }
        found.sort_unstable();
        found
    }

    /// Lets these be there, though nothing here reads them.
    pub fn pass(&self, names: &[&str]) {
        for name in names {
            let _ = self.raw(name);
        }
    }

    /// Why this one will not do.
    pub fn refuse(&self, name: &str, why: &str) -> Error {
        let value = self.config.get(name).map_or("", String::as_str);
        let shown: String = value.chars().take(80).collect();
        invalid(format!("{name}: {shown:?} {why}"))
    }

    /// Refuses what has not been read.
    pub fn finish(&self) -> Result<()> {
        let read = self.read.borrow();
        let mut unread: Vec<&str> = self.config.keys().map(String::as_str).filter(|name| !read.contains(name)).collect();
        if unread.is_empty() {
            return Ok(());
        }
        unread.sort_unstable();
        Err(invalid(format!("{}: this middleware has no such setting", unread.join(", "))))
    }
}

/// Whether it may be the name of a header or a method.
pub fn is_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A time as one or more numbers with units.
pub fn duration(text: &str) -> Option<Duration> {
    let mut rest = text;
    let mut whole = Duration::ZERO;
    while !rest.is_empty() {
        let (number, after) = rest.split_at_checked(rest.find(|c: char| !c.is_ascii_digit() && c != '.')?)?;
        let (unit, after) = after.split_at_checked(after.find(|c: char| c.is_ascii_digit()).unwrap_or(after.len()))?;
        let seconds = match unit {
            "ns" => 1e-9,
            "us" | "µs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        whole = whole.checked_add(Duration::try_from_secs_f64(number.parse::<f64>().ok()? * seconds).ok()?)?;
        rest = after;
    }
    Some(whole)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_has_its_units() {
        for (text, millis) in [("30s", Some(30_000)), ("1m30s", Some(90_000)), ("1.5h", Some(5_400_000)), ("250ms", Some(250))] {
            assert_eq!(duration(text).map(|d| d.as_millis()), millis, "{text}");
        }
        for text in ["5", "s", "1d", "-1s", "1..s", "1e9h", "99999999999999999999h"] {
            assert_eq!(duration(text), None, "{text}");
        }
    }

    #[test]
    fn what_is_not_read_is_refused_by_name() -> Result<()> {
        let config = HashMap::from([("burst".into(), "5".into()), ("brust".into(), "9".into())]);
        let fields = Fields::new(&config);
        assert_eq!(fields.number("burst", 1..=10)?, Some(5));
        assert!(fields.finish().is_err_and(|e| e.message.starts_with("brust:")));
        fields.pass(&["brust"]);
        fields.finish()
    }
}
