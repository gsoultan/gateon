// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Text without the credentials in it, for what leaves the gateway.
//!
//! It goes by names and by shapes, and hides too much rather than too little.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

/// Stands where a credential was.
pub const MASK: &str = "[REDACTED]";
/// A name with one of these in it is a credential's.
const PARTS: [&str; 10] = ["token", "secret", "passw", "key", "auth", "session", "credential", "signature", "bearer", "jwt"];
/// These are ones by themselves; as parts they are in "zipcode" too.
const WHOLE: [&str; 11] = ["cookie", "set-cookie", "code", "state", "pass", "pwd", "pin", "otp", "sig", "ticket", "samlresponse"];
/// Credentials that no name has to announce: what follows a scheme, a JSON
/// Web Token, a PASETO token, this gateway's own, and keys of well-known
/// services.
const SHAPES: &str = r"(?x)
      (?i:\b(?:bearer|basic)(?:[\ +]|%20)+) [A-Za-z0-9._~+/=%-]{8,}
    | eyJ[A-Za-z0-9_-]{6,} \. [A-Za-z0-9_-]+ \. [A-Za-z0-9_-]*
    | \bv[1-4]\.(?:local|public)\.[A-Za-z0-9_.-]+
    | gateon_tok_[A-Za-z0-9_-]+
    | \b(?:sk|rk|pk)[-_][A-Za-z0-9_-]{16,}
    | \bgh[a-z]_[A-Za-z0-9]{20,}
    | \b(?:AKIA|ASIA)[0-9A-Z]{16}\b
    | -----BEGIN\ [A-Z\ ]*PRIVATE\ KEY-----[^-]*(?:-----END\ [A-Z\ ]*-----)?";

static KNOWN: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(SHAPES).ok());

/// Whether what has this name is a credential.
pub fn is_credential(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    PARTS.iter().any(|part| name.contains(part)) || WHOLE.contains(&name.as_str())
}

/// The name that ends where a value's sign is, and whether it is in quotes.
fn name(before: &str) -> (&str, bool) {
    let bare = before.trim_end_matches(['"', '\'', '\\', ' ']);
    let is_part = |c: char| c.is_ascii_alphanumeric() || "-_.%[]".contains(c);
    let name = bare.rfind(|c: char| !is_part(c)).and_then(|at| bare.get(at..)).unwrap_or(bare);
    (name.trim_start_matches(|c| !is_part(c)), before.trim_end().ends_with(['"', '\'']))
}

/// Where the value ends that `text` begins with, which has others in it: with
/// its last bracket, or not at all where that is missing.
fn nested(text: &str) -> usize {
    let (mut depth, mut is_quoted, mut is_escaped) = (0_usize, false, false);
    for (at, c) in text.char_indices() {
        match c {
            _ if is_escaped => is_escaped = false,
            '\\' => is_escaped = is_quoted,
            '"' => is_quoted = !is_quoted,
            '{' | '[' if !is_quoted => depth += 1,
            '}' | ']' if !is_quoted => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at + 1;
                }
            }
            _ => {}
        }
    }
    text.len()
}

/// Where in `text` a value begins and ends. `text` is what follows its sign.
fn value(text: &str, sign: char, is_quoted: bool) -> (usize, usize) {
    let start = text.len() - text.trim_start_matches([' ', '\t']).len();
    let rest = text.get(start..).unwrap_or_default();
    let line = rest.find(['\r', '\n']).unwrap_or(rest.len());
    let slashes = rest.len() - rest.trim_start_matches('\\').len();
    let quote = rest.get(slashes..).and_then(|rest| rest.chars().next()).filter(|c| matches!(c, '"' | '\''));
    if let Some(quote) = quote {
        // As deep in quotes as it began it ends: `\"` inside `"`.
        let start = start + slashes + 1;
        let inside = text.get(start..).unwrap_or_default();
        let mut run = 0;
        for (at, c) in inside.char_indices() {
            if c == quote && run == slashes {
                return (start, start + at - slashes);
            }
            run = if c == '\\' { run + 1 } else { 0 };
        }
        return (start, text.len());
    }
    let length = if rest.starts_with(['{', '[']) {
        nested(rest)
    } else if sign == ':' && !is_quoted {
        // A whole header.
        line
    } else {
        rest.find(['&', ';', ',', ' ', '\t', '\r', '\n', '"', '\'', '<', '>', '}']).unwrap_or(rest.len())
    };
    (start, start + length)
}

/// `text` with every credential that can be recognised hidden.
pub fn text(text: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut rest = text;
    let mut from = 0;
    while let Some(at) = rest.get(from..).and_then(|part| part.find([':', '='])).map(|at| at + from) {
        from = at + 1;
        let Some((before, after)) = rest.split_at_checked(at) else { break };
        let sign = if after.starts_with(':') { ':' } else { '=' };
        let (name, is_quoted) = name(before);
        let after = after.get(1..).unwrap_or_default();
        if !is_credential(name) {
            continue;
        }
        let (start, end) = value(after, sign, is_quoted);
        if start < end {
            out.push_str(before);
            out.push(sign);
            out.push_str(after.get(..start).unwrap_or_default());
            out.push_str(MASK);
            rest = after.get(end..).unwrap_or_default();
            from = 0;
        }
    }
    let by_name = if out.is_empty() { Cow::Borrowed(text) } else { Cow::Owned(out + rest) };
    match (KNOWN.as_ref(), by_name) {
        (Some(known), Cow::Borrowed(text)) => known.replace_all(text, MASK),
        (Some(known), Cow::Owned(text)) => Cow::Owned(known.replace_all(&text, MASK).into_owned()),
        // Without them nothing can be said to be free of any.
        (None, _) => Cow::Borrowed(MASK),
    }
}

/// The value of a header, without what may be a credential.
pub fn header<'a>(name: &str, value: &'a str) -> Cow<'a, str> {
    if is_credential(name) { Cow::Borrowed(MASK) } else { text(value) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_credential_is_left_and_the_rest_is() {
        for (with, without) in [
            ("GET /a?api_key=s3cr3t&page=2", "GET /a?api_key=[REDACTED]&page=2"),
            ("user=ann password='two words' x=1", "user=ann password='[REDACTED]' x=1"),
            (r#"{"password": "a \" b", "n": 1}"#, r#"{"password": "[REDACTED]", "n": 1}"#),
            (r#"msg="{\"token\":\"abc\",\"n\":1}" x=1"#, r#"msg="{\"token\":\"[REDACTED]\",\"n\":1}" x=1"#),
            (r#"{"pin": 1234, "n": 1}"#, r#"{"pin": [REDACTED], "n": 1}"#),
            (r#"{"auth": {"a": "b"}}"#, r#"{"auth": [REDACTED]}"#),
            ("Cookie: a=b; c=d\r\nHost: x", "Cookie: [REDACTED]\r\nHost: x"),
            ("Authorization: Bearer abcdefghij", "Authorization: [REDACTED]"),
            ("sent Bearer abcdefghij to x", "sent [REDACTED] to x"),
            ("id eyJhbGciOi.eyJzdWIi.c2ln end", "id [REDACTED] end"),
            ("v4.public.abc-d_e here", "[REDACTED] here"),
            ("used sk-0123456789abcdefgh", "used [REDACTED]"),
            ("password=\"never ends", "password=\"[REDACTED]"),
            ("a=1&code=xyz&zipcode=12345", "a=1&code=[REDACTED]&zipcode=12345"),
        ] {
            assert_eq!(text(with), without, "{with}");
        }
        for same in [
            "",
            "level=INFO msg=\"access log\" method=GET path=/a status=200",
            "the bearer of bad news",
            "http://example.com:8080/a",
            "token=",
            "zażółć: gęślą=jaźń",
        ] {
            assert!(matches!(text(same), Cow::Borrowed(kept) if kept == same), "{same}");
        }
    }
}
