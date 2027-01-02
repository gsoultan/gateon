// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Databases that say where an address is, in MaxMind's format.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Begins the description every such file ends with.
const MARK: &[u8] = b"\xab\xcd\xefMaxMind.com";
/// The most the format lets the description take.
const TAIL: u64 = 128 * 1024;
/// How deep the description's values may be in each other. They are two.
const DEPTH: usize = 8;
/// What lies between the tree of networks and what it says of them.
pub const GAP: u64 = 16;

/// What a database says it is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Database {
    /// Such as `GeoLite2-City`.
    pub kind: String,
    /// In English, if it has one.
    pub description: String,
    /// How many nodes its tree has.
    pub nodes: u64,
    /// How many bits say where a node leads for one bit of the address.
    pub record_size: u64,
    /// Of IP, for which its tree is.
    pub version: u64,
}

/// A value of the description.
#[derive(Debug)]
enum Value {
    Text(String),
    Number(u64),
    Map(Vec<(String, Value)>),
    Other,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    fn number(&mut self, length: usize) -> Option<u64> {
        (length <= 8).then(|| self.take(length))?.map(|bytes| bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        let control = self.number(1)?;
        let kind = match control >> 5 {
            0 => 7 + self.number(1)?,
            kind => kind,
        };
        let size = match control & 31 {
            29 => 29 + self.number(1)?,
            30 => 285 + self.number(2)?,
            31 => 65_821 + self.number(3)?,
            size => size,
        };
        let size = usize::try_from(size).ok()?;
        let deeper = depth.checked_sub(1);
        Some(match kind {
            2 => Value::Text(String::from_utf8_lossy(self.take(size)?).into_owned()),
            5 | 6 | 9 => Value::Number(self.number(size)?),
            7 => {
                let mut pairs = Vec::new();
                for _ in 0..size {
                    let Value::Text(name) = self.value(deeper?)? else { return None };
                    pairs.push((name, self.value(deeper?)?));
                }
                Value::Map(pairs)
            }
            11 => {
                for _ in 0..size {
                    self.value(deeper?)?;
                }
                Value::Other
            }
            // A boolean is its size.
            14 => Value::Other,
            _ => self.take(size).map(|_| Value::Other)?,
        })
    }
}

/// What the end of a file says of it, and where in that end it begins to.
fn described(tail: &[u8]) -> Option<(usize, Database)> {
    let at = tail.windows(MARK.len()).rposition(|w| w == MARK)?;
    let Value::Map(pairs) = Reader(tail.get(at + MARK.len()..)?).value(DEPTH)? else { return None };
    let mut found = Database::default();
    for (name, value) in pairs {
        match (name.as_str(), value) {
            ("database_type", Value::Text(kind)) => found.kind = kind,
            ("node_count", Value::Number(count)) => found.nodes = count,
            ("ip_version", Value::Number(version)) => found.version = version,
            ("record_size", Value::Number(size)) => found.record_size = size,
            ("description", Value::Map(texts)) => {
                let english = texts.into_iter().find(|(language, _)| language == "en");
                if let Some((_, Value::Text(text))) = english {
                    found.description = text;
                }
            }
            _ => {}
        }
    }
    ([24, 28, 32].contains(&found.record_size) && found.nodes > 0).then_some((at, found))
}

/// What the file at `path` is, when it is a whole database.
pub fn read(path: &Path) -> Option<Database> {
    let open = || -> std::io::Result<(u64, Vec<u8>)> {
        let mut file = File::open(path)?;
        let length = file.metadata()?.len();
        file.seek(SeekFrom::Start(length.saturating_sub(TAIL)))?;
        let mut tail = Vec::new();
        file.take(TAIL).read_to_end(&mut tail)?;
        Ok((length, tail))
    };
    if path.as_os_str().is_empty() {
        return None;
    }
    let (length, tail) = open().ok()?;
    let (at, found) = described(&tail)?;
    let before = length.saturating_sub((tail.len() - at) as u64);
    let tree = found.nodes.checked_mul(found.record_size / 4)?.checked_add(GAP)?;
    (tree <= before).then_some(found)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::scratch;

    fn text(text: &str) -> Vec<u8> {
        [&[2 << 5 | u8::try_from(text.len()).unwrap_or(0)], text.as_bytes()].concat()
    }

    /// A database of a kind that knows of no network.
    pub fn empty(kind: &str) -> Vec<u8> {
        [&[0; 6 + 16][..], &described_as(kind, 24, 6)].concat()
    }

    /// The end of a database with one node.
    pub fn described_as(kind: &str, record_size: u8, version: u8) -> Vec<u8> {
        let description = [&[7 << 5 | 1][..], &text("en"), &text("for a test")].concat();
        let about = [
            &[7 << 5 | 6][..],
            &text("database_type"),
            &text(kind),
            &text("description"),
            &description,
            &text("languages"),
            &[1, 4],
            &text("en"),
            &text("node_count"),
            &[6 << 5 | 1, 1],
            &text("record_size"),
            &[5 << 5 | 1, record_size],
            &text("ip_version"),
            &[5 << 5 | 1, version],
        ];
        [MARK, &about.concat()].concat()
    }

    #[test]
    fn a_database_is_known_by_what_it_says_of_itself() -> beerus::Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("x.mmdb");
        assert!(read(&path).is_none() && read(Path::new("")).is_none());
        let good = empty("GeoLite2-City");
        std::fs::write(&path, [&vec![0; 200_000], good.as_slice()].concat())?;
        let found = read(&path).unwrap_or_default();
        assert_eq!((found.kind.as_str(), found.description.as_str()), ("GeoLite2-City", "for a test"));
        let (_, without_tree) = good.split_at(22);
        for bad in [b"a page that says the download failed".as_slice(), without_tree, MARK] {
            std::fs::write(&path, bad)?;
            assert!(read(&path).is_none(), "{bad:?}");
        }
        // Wherever it ends too early, and whatever a byte of it is, it is an
        // answer and not a panic.
        for cut in 0..good.len() {
            let _ = described(good.get(..cut).unwrap_or_default());
            for byte in [0, 0x1f, 0xe0, 0xff] {
                let mut bad = good.clone();
                bad.iter_mut().skip(cut).take(1).for_each(|b| *b = byte);
                let _ = described(&bad);
            }
        }
        Ok(())
    }
}
