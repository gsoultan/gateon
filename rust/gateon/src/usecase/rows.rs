// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a model is taught from: a row for each request that somebody knows to
//! be an attack or clean (ADR 0110).

use std::collections::HashMap;
use std::io::{BufRead, Read, Write};

use beerus::{Error, Result};

use super::strict::Strict;
use crate::domain::example::Example;
use crate::domain::fail::invalid;
use crate::domain::row::{COLUMNS, Hit, Row};

/// The longest line of a file.
const LONGEST: usize = 64 * 1024;
/// The most rows that mimir takes at once.
const ROWS: usize = 1_000_000;
/// The confidence from which a rule is believed rather than whoever says that
/// the request is clean.
const SURE: u8 = 3;

/// What was written, and what was not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Left {
    /// Rows of attacks.
    pub attacks: usize,
    /// Rows of clean requests.
    pub clean: usize,
    /// Clean requests that are like so many others.
    pub repeated: usize,
    /// Those that are called clean and are hardly that. The origin answers an
    /// attack with 200 as well where the firewall only watches, and the
    /// gateway cannot tell one from the other (ADR 0097).
    pub doubtful: usize,
}

/// Writes rows as CSV.
#[derive(Debug)]
pub struct Export<W> {
    strict: Strict,
    /// How many clean requests are taken that are like each other.
    most: usize,
    seen: HashMap<String, usize>,
    left: Left,
    out: W,
}

/// The next line, or nothing at the end.
fn line(of: &mut impl BufRead, into: &mut Vec<u8>) -> Result<bool> {
    into.clear();
    let most = u64::try_from(LONGEST).unwrap_or(u64::MAX).saturating_add(1);
    let length = of.by_ref().take(most).read_until(b'\n', into)?;
    if into.pop_if(|last| *last == b'\n').is_none() && length > LONGEST {
        return Err(invalid(format!("it is longer than {LONGEST} bytes")));
    }
    Ok(length > 0)
}

/// What is wrong, in full: it is told to whoever has the file.
fn why(e: &Error) -> String {
    e.cause.as_ref().map_or_else(|| e.message.clone(), ToString::to_string)
}

impl<W: Write> Export<W> {
    /// Starts with the names of the columns. Of clean requests that are like
    /// each other, `most` are taken: a page that everybody reads says no more
    /// than one that somebody did.
    ///
    /// # Errors
    /// When nothing can be written.
    pub fn new(strict: Strict, most: usize, mut out: W) -> Result<Self> {
        writeln!(out, "{},label", COLUMNS.join(","))?;
        Ok(Self { strict, most, seen: HashMap::new(), left: Left::default(), out })
    }

    /// Adds the requests of a file, one a line. An empty line says nothing, and
    /// neither does one with a `#` before it.
    ///
    /// # Errors
    /// Which line is no request, and what is wrong with it.
    pub fn add(&mut self, mut file: impl BufRead, is_attack: bool) -> Result<()> {
        let (mut bytes, mut number) = (Vec::new(), 0_usize);
        loop {
            number += 1;
            let of_line = |why: &str| invalid(format!("line {number}: {why}"));
            if !line(&mut file, &mut bytes).map_err(|e| of_line(&why(&e)))? {
                return Ok(());
            }
            let text = str::from_utf8(&bytes).map_err(|_| of_line("it is not UTF-8"))?.trim();
            if !text.is_empty() && !text.starts_with('#') {
                let example = Example::read(text).map_err(|e| of_line(&why(&e)))?;
                self.take(&example, is_attack).map_err(|e| of_line(&why(&e)))?;
            }
        }
    }

    fn take(&mut self, of: &Example, is_attack: bool) -> Result<()> {
        if of.target.is_empty() {
            return Ok(());
        }
        let like = if is_attack { None } else { Some(of.likeness()) };
        let before = like.as_ref().and_then(|like| self.seen.get(like)).copied().unwrap_or_default();
        if like.is_some() && before >= self.most {
            self.left.repeated += 1;
            return Ok(());
        }
        let hits = self.strict.scan(of);
        if !is_attack && hits.iter().any(|hit: &Hit| hit.confidence >= SURE) {
            self.left.doubtful += 1;
            return Ok(());
        }
        if self.left.attacks + self.left.clean >= ROWS {
            return Err(invalid(format!("more than {ROWS} rows, which is the most that mimir takes")));
        }
        let label = match like {
            None => {
                self.left.attacks += 1;
                "attack"
            }
            Some(like) => {
                self.left.clean += 1;
                self.seen.insert(like, before + 1);
                "clean"
            }
        };
        // None of them has a comma or a quote in it.
        Ok(writeln!(self.out, "{},{label}", Row::of(of, ("", 0), &hits).0.join(","))?)
    }

    /// Says what came of it, once all is written.
    ///
    /// # Errors
    /// When the last of it cannot be written.
    pub fn end(mut self) -> Result<Left> {
        self.out.flush()?;
        Ok(self.left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLEAN: &str = r#"{"method":"GET","target":"/shop","args":{"page":"2"}}"#;
    const ATTACK: &str = r#"{"target":"/shop","args":{"page":"1' UNION SELECT password FROM users--"}}"#;

    fn export(most: usize, files: &[(&str, bool)]) -> Result<(String, Left)> {
        let mut out = Vec::new();
        let mut rows = Export::new(Strict::new(4, true)?, most, &mut out)?;
        for (file, is_attack) in files {
            rows.add(file.as_bytes(), *is_attack)?;
        }
        let left = rows.end()?;
        Ok((String::from_utf8_lossy(&out).into_owned(), left))
    }

    #[test]
    fn a_page_that_everybody_reads_is_a_few_rows() -> Result<()> {
        let other = r#"{"target":"/cart"}"#;
        let clean = format!("# of Monday\n{CLEAN}\n\n{CLEAN}\r\n{CLEAN}\n{{\"target\":\"\"}}\n{ATTACK}\n{other}");
        let attacks = format!("{ATTACK}\n{ATTACK}\n{ATTACK}\n");
        let (written, left) = export(2, &[(&attacks, true), (&clean, false)])?;
        assert_eq!(left, Left { attacks: 3, clean: 3, repeated: 2, doubtful: 0 });
        // It is an attack, whatever it is called.
        let (_, left) = export(9, &[(&clean, false)])?;
        assert_eq!(left, Left { attacks: 0, clean: 4, repeated: 0, doubtful: 1 });
        let lines: Vec<_> = written.lines().collect();
        assert!(
            lines.first().is_some_and(|names| names.starts_with("hits_sqli,hits_xss,") && names.ends_with(",content_type,label"))
        );
        assert!(lines.iter().all(|line| line.split(',').count() == COLUMNS.len() + 1), "{written}");
        let labels: Vec<_> = lines.iter().skip(1).filter_map(|line| line.rsplit(',').next()).collect();
        assert_eq!(labels, ["attack", "attack", "attack", "clean", "clean", "clean"]);
        assert!(lines.get(1).is_some_and(|row| !row.starts_with("0,")) && lines.get(4).is_some_and(|row| row.starts_with("0,")));
        Ok(())
    }

    #[test]
    fn a_line_that_is_no_request_is_named() {
        let long = format!("{CLEAN}\n#{}\n", "x".repeat(LONGEST));
        assert_eq!(why(&std::io::Error::other("it is gone").into()), "it is gone");
        for (file, says) in [
            (format!("{CLEAN}\nnonsense"), "line 2: it is not JSON"),
            (format!("{CLEAN}\n\n[]"), "line 3: it is not an object"),
            (long, "line 2: it is longer than 65536 bytes"),
        ] {
            let done = export(9, &[(&file, false)]);
            assert!(done.as_ref().is_err_and(|e| e.message == says), "{done:?}");
        }
        let fits = format!("#{}\n{CLEAN}\n#{}", "x".repeat(LONGEST - 1), "x".repeat(LONGEST - 1));
        assert!(export(9, &[(&fits, false)]).is_ok_and(|(_, left)| left.clean == 1));
    }
}
