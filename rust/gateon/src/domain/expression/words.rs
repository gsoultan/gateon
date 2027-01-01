// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! An expression in words.

/// The signs, longer ones before those they begin with.
const SIGNS: [&str; 25] = [
    "&&", "||", "==", "!=", "<=", ">=", "<", ">", "!", "+", "-", "*", "/", "%", "?", ":", "(", ")", "[", "]", "{", "}", ".", ",",
    ";",
];

/// A word.
#[derive(Clone, Debug, PartialEq)]
pub enum Word {
    /// Of something, or a word of the language.
    Name(String),
    /// A whole number. One that is too large for its sign is [`None`]: the
    /// lowest there is has to be written with a minus before it.
    Whole(u64),
    Real(f64),
    Text(String),
    Sign(&'static str),
}

struct Left<'a>(&'a str);

impl<'a> Left<'a> {
    fn take(&mut self, is_in: impl Fn(char) -> bool) -> &'a str {
        let end = self.0.find(|c| !is_in(c)).unwrap_or(self.0.len());
        let (taken, rest) = self.0.split_at_checked(end).unwrap_or((self.0, ""));
        self.0 = rest;
        taken
    }

    fn skip(&mut self, what: &str) -> bool {
        let rest = self.0.strip_prefix(what);
        self.0 = rest.unwrap_or(self.0);
        rest.is_some()
    }

    fn next(&mut self) -> Option<char> {
        let mut all = self.0.chars();
        let next = all.next();
        self.0 = all.as_str();
        next
    }

    fn number(&mut self) -> Result<Word, String> {
        let whole = self.0;
        if self.skip("0x") || self.skip("0X") {
            let digits = self.take(|c| c.is_ascii_hexdigit());
            let value = u64::from_str_radix(digits, 16).map_err(|_| "a number is no number, or too large")?;
            let _ = self.skip("u") || self.skip("U");
            return Ok(Word::Whole(value));
        }
        self.take(|c| c.is_ascii_digit());
        let mut is_real = false;
        if self.0.strip_prefix('.').is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit())) {
            is_real = true;
            self.next();
            self.take(|c| c.is_ascii_digit());
        }
        if self.skip("e") || self.skip("E") {
            is_real = true;
            let _ = self.skip("-") || self.skip("+");
            self.take(|c| c.is_ascii_digit());
        }
        let text = whole.strip_suffix(self.0).unwrap_or(whole);
        let bad = || format!("{text} is no number, or too large");
        if is_real {
            return text.parse().ok().filter(|real: &f64| real.is_finite()).map(Word::Real).ok_or_else(bad);
        }
        let _ = self.skip("u") || self.skip("U");
        text.parse().map(Word::Whole).map_err(|_| bad())
    }

    /// The character after a backslash stands for.
    fn escaped(&mut self) -> Option<char> {
        let of = self.next()?;
        let length = match of {
            'n' => return Some('\n'),
            't' => return Some('\t'),
            'r' => return Some('\r'),
            'a' => return Some('\x07'),
            'b' => return Some('\x08'),
            'f' => return Some('\x0c'),
            'v' => return Some('\x0b'),
            '\\' | '\'' | '"' | '?' | '`' => return Some(of),
            '0'..='3' => {
                let (digits, rest) = self.0.split_at_checked(2)?;
                self.0 = rest;
                return char::from_u32(of.to_digit(8)? * 64 + u32::from_str_radix(digits, 8).ok()?);
            }
            'x' | 'X' => 2,
            'u' => 4,
            'U' => 8,
            _ => return None,
        };
        let (digits, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        char::from_u32(u32::from_str_radix(digits, 16).ok().filter(|_| !digits.starts_with('+'))?)
    }

    fn text(&mut self, is_raw: bool) -> Result<Word, String> {
        let quote = ["\"\"\"", "'''", "\"", "'"].into_iter().find(|quote| self.skip(quote)).unwrap_or("'");
        let mut text = String::new();
        loop {
            if self.skip(quote) {
                return Ok(Word::Text(text));
            }
            match self.next() {
                Some('\\') if !is_raw => text.push(self.escaped().ok_or("a text has a backslash before nothing it knows")?),
                Some('\n') if quote.len() == 1 => return Err("a text ends at the end of its line".into()),
                Some(c) => text.push(c),
                None => return Err("a text does not end".into()),
            }
        }
    }
}

/// The words of `text`.
///
/// # Errors
/// What is none.
pub fn words(text: &str) -> Result<Vec<Word>, String> {
    let (mut left, mut words) = (Left(text), Vec::new());
    loop {
        left.take(char::is_whitespace);
        let Some(first) = left.0.chars().next() else { return Ok(words) };
        let is_quoted = |rest: Option<&str>| rest.is_some_and(|rest| rest.starts_with(['\'', '"']));
        words.push(if left.skip("//") {
            left.take(|c| c != '\n');
            continue;
        } else if is_quoted(Some(left.0)) {
            left.text(false)?
        } else if is_quoted(left.0.strip_prefix(['r', 'R'])) {
            left.next();
            left.text(true)?
        } else if is_quoted(left.0.strip_prefix(['b', 'B'])) {
            return Err("byte strings cannot be used here".into());
        } else if first.is_ascii_digit() {
            left.number()?
        } else if first.is_ascii_alphabetic() || first == '_' {
            Word::Name(left.take(|c| c.is_ascii_alphanumeric() || c == '_').to_owned())
        } else {
            let sign = SIGNS.into_iter().find(|sign| left.skip(sign));
            Word::Sign(sign.ok_or_else(|| format!("{first:?} means nothing"))?)
        });
    }
}
