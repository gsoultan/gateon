// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Forms with files in them, as browsers send them.
//!
//! What a backend would read in another way than is done here is no form at
//! all: whoever could write such a body would have a file in it that nobody
//! has looked at.

use std::borrow::Cow;

use memchr::memmem;

use super::policy::is_token;

/// The longest boundary there may be, as of RFC 2046.
const LONGEST: usize = 70;
/// The most parts and the most headers of one.
const MOST: (usize, usize) = (10_000, 32);

/// One part of a form.
#[derive(Debug)]
pub struct Part<'a> {
    headers: Vec<(&'a str, Cow<'a, str>)>,
    /// What is in it.
    pub body: &'a [u8],
}

/// What a header says after its first word: names, each with a value.
type Parameters<'a> = Vec<(String, Cow<'a, str>)>;

/// Reads `; name=value; name="value"`. In quotes a backslash stands before a
/// quote, and anywhere else for itself: that is how browsers write paths.
fn parameters(mut rest: &str) -> Option<Parameters<'_>> {
    let mut all = Parameters::new();
    loop {
        rest = rest.trim();
        if rest.is_empty() {
            return Some(all);
        }
        rest = rest.strip_prefix(';')?.trim_start();
        if rest.is_empty() {
            return Some(all);
        }
        let (name, after) = rest.split_once('=')?;
        let name = name.trim().to_ascii_lowercase();
        let after = after.trim_start();
        let value = if let Some(quoted) = after.strip_prefix('"') {
            let (value, left) = quotation(quoted)?;
            rest = left;
            value
        } else {
            let end = after.find(';').unwrap_or(after.len());
            let (value, left) = after.split_at_checked(end)?;
            rest = left;
            Cow::Borrowed(value.trim())
        };
        if !is_token(&name) || all.iter().any(|(of, _)| *of == name) {
            return None;
        }
        all.push((name, value));
    }
}

fn quotation(text: &str) -> Option<(Cow<'_, str>, &str)> {
    let mut from = 0;
    loop {
        let end = from + text.get(from..)?.find('"')?;
        if !text.get(..end)?.ends_with('\\') {
            let inner = text.get(..end)?;
            let value = if inner.contains("\\\"") { Cow::Owned(inner.replace("\\\"", "\"")) } else { Cow::Borrowed(inner) };
            return Some((value, text.get(end + 1..)?));
        }
        from = end + 1;
    }
}

/// Whether a body is said to be such a form.
pub fn is_form(kind: &str) -> bool {
    kind.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("multipart/form-data")
}

/// What stands between its parts.
pub fn boundary(kind: &str) -> Option<String> {
    let all = parameters(kind.get(kind.find(';')?..)?)?;
    let (_, boundary) = all.into_iter().find(|(name, _)| name == "boundary")?;
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b);
    let is_good = (1..=LONGEST).contains(&boundary.len()) && boundary.bytes().all(is_plain) && !boundary.ends_with(' ');
    is_good.then(|| boundary.into_owned())
}

/// The parts of a form, or nothing when it is none.
pub fn parts<'a>(body: &'a [u8], boundary: &str) -> Option<Vec<Part<'a>>> {
    let mark = format!("\n--{boundary}");
    let mut all = Vec::new();
    // The first may have a line before it with nothing in it.
    let mut rest = body.strip_prefix(b"\r\n").unwrap_or(body).strip_prefix(mark.get(1..)?.as_bytes())?;
    loop {
        if let Some(after) = rest.strip_prefix(b"--") {
            // What follows the last is for nobody.
            return after.iter().all(u8::is_ascii_whitespace).then_some(all);
        }
        let end = memmem::find(rest, b"\r\n")?;
        let (space, part) = rest.split_at_checked(end)?;
        if !space.iter().all(|b| matches!(b, b' ' | b'\t')) || all.len() == MOST.0 {
            return None;
        }
        // It may have no headers, and be over right after them.
        let next = memmem::find(part, mark.as_bytes())?;
        let (inner, after) = part.split_at_checked(next)?;
        all.push(part_of(inner.strip_suffix(b"\r")?)?);
        rest = after.get(mark.len()..)?;
    }
}

/// Reads what is between two boundaries, from the end of the first one's
/// line.
fn part_of(text: &[u8]) -> Option<Part<'_>> {
    let end = memmem::find(text, b"\r\n\r\n")?;
    let (head, body) = (text.get(..end)?, text.get(end + 4..)?);
    let mut headers = Vec::new();
    for line in head.split(|b| *b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|b| *b == b':')?;
        let (name, value) = (std::str::from_utf8(line.get(..colon)?).ok()?, line.get(colon + 1..)?);
        let is_twice = headers.iter().any(|(of, _): &(&str, _)| of.eq_ignore_ascii_case(name));
        // A name with a space before it goes on with the line above.
        if !is_token(name) || is_twice || value.contains(&b'\r') || headers.len() == MOST.1 {
            return None;
        }
        headers.push((name, String::from_utf8_lossy(value.trim_ascii())));
    }
    Some(Part { headers, body })
}

impl Part<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(of, _)| of.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_ref())
    }

    fn disposition(&self) -> Option<Parameters<'_>> {
        let text = self.header("content-disposition")?;
        parameters(text.get(text.find(';')?..)?)
    }

    /// The type it says to be of, in small letters.
    pub fn kind(&self) -> String {
        let kind = self.header("content-type").unwrap_or_default();
        kind.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
    }

    /// Where it is in the form it was read from.
    pub fn at(&self, form: &[u8]) -> std::ops::Range<usize> {
        let from = self.body.as_ptr().addr().saturating_sub(form.as_ptr().addr());
        from..from + self.body.len()
    }

    /// The field it is the value of.
    pub fn name(&self) -> Option<String> {
        self.disposition()?.into_iter().find(|(name, _)| name == "name").map(|(_, value)| value.into_owned())
    }

    /// The names of the file it is, if it is one: it can have two. A name
    /// that cannot be read is an empty one.
    pub fn files(&self) -> Option<Vec<String>> {
        let Some(all) = self.disposition() else {
            let text = self.header("content-disposition").unwrap_or_default().to_ascii_lowercase();
            return text.contains("filename").then(Vec::new);
        };
        let named: Vec<_> =
            all.iter().filter(|(name, _)| name.starts_with("filename")).map(|(name, value)| (name, value)).collect();
        let decoded = |(name, value): &(&String, &Cow<'_, str>)| match value.rsplit_once('\'') {
            Some((_, text)) if name.ends_with('*') => beerus::httpx::percent_decode(text, false).unwrap_or_default().into_owned(),
            _ => value.to_string(),
        };
        (!named.is_empty()).then(|| named.iter().map(decoded).collect())
    }

    /// Whether what is in it is written so that nobody sees what it is: it
    /// is a form itself, or is encoded.
    pub fn is_opaque(&self) -> bool {
        let is_nested = |kind: &str| kind.trim_start().get(..10).is_some_and(|start| start.eq_ignore_ascii_case("multipart/"));
        let is_plain = |coding: &str| ["7bit", "8bit", "binary"].iter().any(|plain| coding.eq_ignore_ascii_case(plain));
        self.header("content-type").is_some_and(is_nested)
            || self.header("content-transfer-encoding").is_some_and(|coding| !is_plain(coding))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A part's name, the names of its files and what is in it.
    type Read = (Option<String>, Option<Vec<String>>, String);

    fn form(text: &str) -> Option<Vec<Read>> {
        let all = parts(text.as_bytes(), "b")?;
        Some(all.iter().map(|p| (p.name(), p.files(), String::from_utf8_lossy(p.body).into_owned())).collect())
    }

    fn one(head: &str) -> String {
        format!("--b\r\n{head}\r\n\r\nx\r\n--b--\r\n")
    }

    #[test]
    fn a_form_is_read_as_it_was_sent() {
        let text = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n\r\n--b \r\n\
                    content-disposition: form-data; name=f; filename=\"C:\\x\\\"y.txt\"; filename*=UTF-8''%C3%A9.txt\r\n\
                    Content-Type: text/plain\r\n\r\n\r\n--b--";
        let read = form(text).unwrap_or_default();
        assert_eq!(read.first(), Some(&(Some("a".into()), None, "one\r\n".into())));
        let names = vec!["C:\\x\"y.txt".to_owned(), "é.txt".into()];
        assert_eq!(read.get(1), Some(&(Some("f".into()), Some(names), String::new())));
        assert_eq!(read.len(), 2);
    }

    #[test]
    fn what_could_be_read_in_two_ways_is_no_form() {
        let good = one("Content-Disposition: form-data; name=a");
        assert!(form(&good).is_some());
        for bad in [
            String::new(),
            "x".into(),
            good.replace("--b--\r\n", ""),
            good.replace("--b--\r\n", "--b--\r\nContent-Disposition: more"),
            good.replace("x\r\n--b--", "x\n--b\nContent-Disposition: form-data; filename=a\n\ny\r\n--b--"),
            good.replace("x\r\n--b--", "x\n--b--"),
            good.replace("x\r\n--b--", "x\r\n--bc\r\n--b--"),
            format!("preamble\r\n{good}"),
            one("Content-Disposition: form-data; name=a\r\nContent-Disposition: form-data; filename=b"),
            one("Content-Disposition: form-data;\r\n filename=b"),
            one("Content-Disposition : form-data"),
            one("nothing"),
        ] {
            assert!(form(&bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_file_is_known_however_it_is_named() {
        for (head, files) in [
            ("Content-Disposition: form-data; name=\"filename\"", None),
            ("Content-Disposition: form-data; filename=\"\"", Some(vec![String::new()])),
            ("Content-Disposition: form-data; FILENAME=a", Some(vec!["a".into()])),
            ("Content-Disposition: form-data; name=\"a; filename=b", Some(vec![])),
            ("Content-Disposition: form-data; name=a; name=b; filename=c", Some(vec![])),
            ("X: y", None),
        ] {
            assert_eq!(form(&one(head)).unwrap_or_default().first().map(|(_, files, _)| files.clone()), Some(files), "{head}");
        }
        for (head, is_opaque) in [
            ("Content-Type: Multipart/mixed; boundary=c", true),
            ("Content-Transfer-Encoding: base64", true),
            ("Content-Transfer-Encoding: 8BIT\r\nContent-Type: text/plain", false),
        ] {
            let text = one(head);
            let read = parts(text.as_bytes(), "b").unwrap_or_default();
            assert_eq!(read.first().map(Part::is_opaque), Some(is_opaque), "{head}");
        }
    }

    #[test]
    fn a_boundary_is_one_and_plain() {
        for (kind, expected) in [
            ("multipart/form-data; boundary=b", Some("b")),
            ("Multipart/Form-Data; charset=utf-8; Boundary=\"a b\"", Some("a b")),
            ("multipart/form-data", None),
            ("multipart/form-data; boundary=", None),
            ("multipart/form-data; boundary=a; boundary=b", None),
            ("multipart/form-data; boundary=\"a\r\nb\"", None),
        ] {
            assert_eq!(boundary(kind).as_deref(), expected, "{kind}");
        }
        assert!(is_form("multipart/form-data;boundary=b") && !is_form("multipart/form-datax") && !is_form("text/plain"));
        assert_eq!(boundary(&format!("multipart/form-data; boundary={}", "b".repeat(71))), None);
    }
}
