// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The path of a request: what the routes are asked about, and what the
//! backend is asked for.
//!
//! The route that is chosen and the thing the backend serves have to be the
//! same. A path that says where it leads in steps is walked here, before a
//! route is chosen, and the backend gets the result. One that backends read
//! differently from each other is refused.

use std::borrow::Cow;

/// A path that has been read.
#[derive(Debug, PartialEq, Eq)]
pub struct Path<'a> {
    /// What the routes are asked about: decoded, with no steps left in it.
    pub routed: Cow<'a, str>,
    /// What the backend is asked for: as it was sent, when it held no steps.
    pub sent: Cow<'a, str>,
}

/// Why a path is not served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// A percent sign that is not followed by two hexadecimal digits, or a
    /// fragment, which is the client's own business.
    Malformed,
    /// Backends read it differently: some see `..;` and a backslash as steps.
    Ambiguous,
}

impl<'a> Path<'a> {
    /// Reads the path of a request target, without its query. Nothing is
    /// allocated for one that is already plain.
    ///
    /// # Errors
    /// Why it is not served.
    pub fn read(raw: &'a str) -> Result<Self, Refused> {
        if raw.contains('#') {
            return Err(Refused::Malformed);
        }
        let routed = decoded(raw)?;
        if is_ambiguous(&routed) {
            return Err(Refused::Ambiguous);
        }
        if !has_steps(&routed) {
            return Ok(Self { routed: bare(routed), sent: Cow::Borrowed(raw) });
        }
        let walked = walked(&routed);
        Ok(Self { sent: Cow::Owned(encoded(&walked)), routed: bare(Cow::Owned(walked)) })
    }
}

impl Path<'_> {
    /// One that a middleware made, read as any other.
    ///
    /// # Errors
    /// As [`Path::read`].
    pub fn made(raw: &str) -> Result<Path<'static>, Refused> {
        let Path { routed, sent } = Path::read(raw)?;
        Ok(Path { routed: Cow::Owned(routed.into_owned()), sent: Cow::Owned(sent.into_owned()) })
    }
}

fn digit(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).and_then(|d| u8::try_from(d).ok())
}

fn decoded(raw: &str) -> Result<Cow<'_, str>, Refused> {
    if !raw.contains('%') {
        return Ok(Cow::Borrowed(raw));
    }
    let mut bytes = Vec::with_capacity(raw.len());
    let mut rest = raw.bytes();
    while let Some(byte) = rest.next() {
        bytes.push(match byte {
            b'%' => {
                let (high, low) = (rest.next().and_then(digit), rest.next().and_then(digit));
                high.zip(low).map(|(high, low)| high << 4 | low).ok_or(Refused::Malformed)?
            }
            other => other,
        });
    }
    // Rules are text. What is no text keeps its place and matches nothing.
    Ok(Cow::Owned(String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())))
}

/// Tomcat and Spring drop what follows a `;` in a segment and then walk the
/// dots that are left; IIS takes a backslash for a slash.
fn is_ambiguous(path: &str) -> bool {
    path.bytes().any(|b| b == b'\\')
        || path.contains(';') && path.split('/').any(|segment| segment.starts_with("..;") || segment.starts_with(".;"))
}

/// The path without the parameters of its segments. Java's servers serve
/// `/admin;x=1` as `/admin`, so it is the route of `/admin` that has it, and
/// not one that guards less.
fn bare(path: Cow<'_, str>) -> Cow<'_, str> {
    if !path.contains(';') {
        return path;
    }
    let mut bare = String::with_capacity(path.len());
    for (at, segment) in path.split('/').enumerate() {
        if at > 0 {
            bare.push('/');
        }
        bare.push_str(segment.split(';').next().unwrap_or_default());
    }
    Cow::Owned(bare)
}

fn has_steps(path: &str) -> bool {
    let is_step = |pair: &[u8]| matches!(pair, [b'/', b'/' | b'.']);
    !path.starts_with('/') || path.as_bytes().windows(2).any(is_step)
}

fn walked(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => drop(kept.pop()),
            name => kept.push(name),
        }
    }
    let mut walked = String::with_capacity(path.len() + 1);
    for segment in &kept {
        walked.push('/');
        walked.push_str(segment);
    }
    // A rule can tell a path that ends with a slash from one that does not.
    if walked.is_empty() || path.ends_with('/') {
        walked.push('/');
    }
    walked
}

/// Writes a byte of a path as it is sent.
pub fn encode(byte: u8, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let hex = |half: u8| char::from(HEX.get(usize::from(half)).copied().unwrap_or(b'0'));
    if byte.is_ascii_alphanumeric() || b"/-_.~$&+,:;=@".contains(&byte) {
        out.push(char::from(byte));
    } else {
        out.extend(['%', hex(byte >> 4), hex(byte & 15)]);
    }
}

fn encoded(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    path.bytes().for_each(|byte| encode(byte, &mut out));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_walked_before_anybody_reads_it() {
        for (raw, routed, sent) in [
            ("/", "/", "/"),
            ("/a/b.c", "/a/b.c", "/a/b.c"),
            ("/%61dmin", "/admin", "/%61dmin"),
            ("/a%2Fb", "/a/b", "/a%2Fb"),
            ("//admin", "/admin", "/admin"),
            ("/api/../admin", "/admin", "/admin"),
            ("/api/%2e%2e/admin/", "/admin/", "/admin/"),
            ("/api/..%2fadmin", "/admin", "/admin"),
            ("/../../admin", "/admin", "/admin"),
            ("/./a%20b/.", "/a b", "/a%20b"),
            ("/..", "/", "/"),
            ("/a/../", "/", "/"),
            ("/api/%252e%252e/admin", "/api/%2e%2e/admin", "/api/%252e%252e/admin"),
            ("/..a/.b", "/..a/.b", "/..a/.b"),
            ("*", "/*", "/%2A"),
            ("/admin;x=1/b;y", "/admin/b", "/admin;x=1/b;y"),
            ("/%ff", "/\u{fffd}", "/%ff"),
        ] {
            let read = Path::read(raw);
            assert!(read.as_ref().is_ok_and(|p| p.routed == routed && p.sent == sent), "{raw}: {read:?}");
        }
    }

    #[test]
    fn what_backends_read_differently_is_refused() {
        for raw in ["/a/..;/b", "/a/..;x=1/b", "/a/.;/b", "/a/..%3b/b", "/a/..\\b", "/a%5cb", "/%2e%2e;/b"] {
            assert_eq!(Path::read(raw), Err(Refused::Ambiguous), "{raw}");
        }
        for raw in ["/%", "/%4", "/%zz", "/a%2", "/a#b"] {
            assert_eq!(Path::read(raw), Err(Refused::Malformed), "{raw}");
        }
    }
}
