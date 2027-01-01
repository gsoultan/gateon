// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How a middleware changes the path of a request.
//!
//! The path is changed as it was sent. What stands for a character that would
//! divide it otherwise, such as `%2F`, stays as it is: a path that is decoded
//! for the change and encoded again names something else.

use std::borrow::Cow;

use super::path::encode;
use super::policy::{Reroute, Rewrite};

/// Whether a character may be written out without changing what the path
/// says.
fn is_plain(byte: u8) -> bool {
    !byte.is_ascii_control() && !b"/\\%?#".contains(&byte)
}

/// The path as its rules are written: with every character that can be.
fn plain(sent: &str) -> Cow<'_, str> {
    if !sent.contains('%') {
        return Cow::Borrowed(sent);
    }
    let digit = |byte: Option<&u8>| byte.and_then(|b| char::from(*b).to_digit(16)).and_then(|d| u8::try_from(d).ok());
    let (bytes, mut out, mut at) = (sent.as_bytes(), Vec::with_capacity(sent.len()), 0);
    while let Some(byte) = bytes.get(at) {
        let pair = digit(bytes.get(at + 1)).zip(digit(bytes.get(at + 2)));
        match pair.map(|(high, low)| high << 4 | low).filter(|b| *byte == b'%' && is_plain(*b)) {
            Some(decoded) => (out.push(decoded), at += 3).1,
            None => (out.push(*byte), at += 1).1,
        }
    }
    String::from_utf8(out).map_or(Cow::Borrowed(sent), Cow::Owned)
}

/// A path as it is sent, from one as rules are written.
fn sent(plain: &str) -> String {
    let mut out = String::with_capacity(plain.len() + 1);
    if !plain.starts_with('/') {
        out.push('/');
    }
    let is_escape = |at: usize| plain.as_bytes().get(at + 1..at + 3).is_some_and(|two| two.iter().all(u8::is_ascii_hexdigit));
    for (at, byte) in plain.bytes().enumerate() {
        if byte == b'%' && is_escape(at) { out.push('%') } else { encode(byte, &mut out) }
    }
    out
}

/// What is left of a path below `prefix`; nothing when it is not.
fn below<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    path.strip_prefix(prefix).filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl Reroute {
    /// The path a request gets for the one it was sent with; nothing when it
    /// stays as it is.
    pub fn apply(&self, path: &str) -> Option<String> {
        let now = plain(path);
        match self {
            // One that is there already is not added again.
            Self::Add(prefix) => below(&now, prefix).is_none().then(|| sent(&format!("{prefix}{now}"))),
            Self::Strip(prefixes) => prefixes.iter().filter(|p| *p != "/").find_map(|prefix| below(&now, prefix)).map(sent),
            Self::Cut(pattern) => changed(&now, pattern.replace_all(&now, "")),
            Self::Replace(path) => Some(sent(path)),
            Self::Rewrite(pattern, with) => changed(&now, pattern.replace_all(&now, with.as_str())),
        }
    }

    /// Whether the backend is told the path there was.
    pub fn is_told(&self) -> bool {
        matches!(self, Self::Replace(_) | Self::Rewrite(..))
    }
}

fn changed(before: &str, after: Cow<'_, str>) -> Option<String> {
    (before != after).then(|| sent(&after))
}

/// A name or a value in a query, with what would end it encoded.
fn escape(text: &str, out: &mut String) {
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~*".contains(&byte) { out.push(char::from(byte)) } else { push_hex(byte, out) }
    }
}

fn push_hex(byte: u8, out: &mut String) {
    use std::fmt::Write;
    // Writing to a string does not fail.
    let _ = write!(out, "%{byte:02X}");
}

/// Whether a part of a query, as it was sent, is this parameter.
fn is_named(part: &str, name: &str) -> bool {
    let key = part.split('=').next().unwrap_or_default();
    key == name || (key.contains(['%', '+']) && plain_query(key) == name)
}

fn plain_query(key: &str) -> String {
    let (mut bytes, mut out) = (key.bytes(), Vec::with_capacity(key.len()));
    while let Some(byte) = bytes.next() {
        let digit = |b: Option<u8>| b.and_then(|b| char::from(b).to_digit(16)).and_then(|d| u8::try_from(d).ok());
        out.push(match byte {
            b'+' => b' ',
            b'%' => digit(bytes.next()).zip(digit(bytes.next())).map_or(b'%', |(high, low)| high << 4 | low),
            other => other,
        });
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Rewrite {
    /// The query a request gets: what was sent, with the parameters that are
    /// set in place of any of their names.
    pub fn query(&self, sent: Option<&str>) -> Option<String> {
        if self.query.is_empty() {
            return None;
        }
        let is_set = |part: &str| self.query.iter().any(|(name, _)| is_named(part, name));
        let mut out = String::new();
        for part in sent.unwrap_or_default().split('&').filter(|part| !part.is_empty() && !is_set(part)) {
            out.extend([part, "&"]);
        }
        for (name, value) in &self.query {
            escape(name, &mut out);
            out.push('=');
            escape(value, &mut out);
            out.push('&');
        }
        out.pop();
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use regex::Regex;

    use super::*;

    fn pattern(text: &str) -> Result<Regex, regex::Error> {
        Regex::new(text)
    }

    #[test]
    fn what_divides_a_path_still_does_after_a_change() -> Result<(), regex::Error> {
        let add = Reroute::Add("/in".into());
        let strip = Reroute::Strip(vec!["/b".into(), "/a b".into()]);
        let cut = Reroute::Cut(pattern("^/v[0-9]+")?);
        let swap = Reroute::Rewrite(pattern(r"^/(\w+)/(\w+)")?, "/$2/$1".into());
        for (reroute, path, now) in [
            (&add, "/x%2Fy", Some("/in/x%2Fy")),
            (&add, "/in/x", None),
            (&add, "/inner", Some("/in/inner")),
            (&strip, "/b/c%2Fd%3F", Some("/c%2Fd%3F")),
            (&strip, "/%62/c", Some("/c")),
            (&strip, "/a%20b", Some("/")),
            (&strip, "/bc", None),
            (&strip, "/b%2Fc", None),
            (&cut, "/v12/x%25", Some("/x%25")),
            (&cut, "/v12", Some("/")),
            (&cut, "/x", None),
            (&swap, "/é/b/ü", Some("/b/%C3%A9/%C3%BC")),
            (&swap, "/%C3%A9/b", Some("/b/%C3%A9")),
            (&swap, "/%ff/b", None),
            (&Reroute::Replace("/f x".into()), "/any", Some("/f%20x")),
        ] {
            assert_eq!(reroute.apply(path).as_deref(), now, "{path} {reroute:?}");
        }
        Ok(())
    }

    #[test]
    fn a_parameter_that_is_set_is_there_once() {
        let rewrite = Rewrite { path: None, query: vec![("who".into(), "a&b".into())] };
        for (sent, now) in
            [(None, "who=a%26b"), (Some("q=1+2&who=x&wh%6F=y"), "q=1+2&who=a%26b"), (Some("&whose=1&who"), "whose=1&who=a%26b")]
        {
            assert_eq!(rewrite.query(sent).as_deref(), Some(now), "{sent:?}");
        }
        assert_eq!(Rewrite { path: None, query: Vec::new() }.query(Some("a")), None);
    }
}
