// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is noted of a request as long as nobody has time for it: numbers and
//! texts, one after the other, in memory that is used again. A note costs the
//! request a copy and no more; what is to be hidden, and how it is written
//! down, is seen to later and elsewhere.

use std::fmt::Display;
use std::io::Write;

/// Notes, one after the other.
#[derive(Debug, Default)]
pub struct Notes(Vec<u8>);

impl Notes {
    /// Notes in memory that was used before.
    pub fn again(mut used: Vec<u8>) -> Self {
        used.clear();
        Self(used)
    }

    /// How much they take.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Their memory.
    pub fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }

    /// Notes a number.
    pub fn number(&mut self, number: u64) {
        self.0.extend_from_slice(&number.to_le_bytes());
    }

    /// Notes a text.
    pub fn text(&mut self, text: &[u8]) {
        self.0.extend_from_slice(&u32::try_from(text.len()).unwrap_or(u32::MAX).to_le_bytes());
        self.0.extend_from_slice(text);
    }

    /// Notes what something is shown as.
    pub fn shown(&mut self, what: &dyn Display) {
        // Memory takes whatever is written to it.
        self.framed(|notes| drop(write!(notes.0, "{what}")));
    }

    /// Notes as one text what `inner` notes.
    pub fn framed(&mut self, inner: impl FnOnce(&mut Self)) {
        let at = self.0.len();
        self.text(b"");
        inner(self);
        let length = u32::try_from(self.0.len() - at - 4).unwrap_or(u32::MAX).to_le_bytes();
        self.0.iter_mut().skip(at).zip(length).for_each(|(place, byte)| *place = byte);
    }

    /// Notes names with their values.
    pub fn pairs<'a>(&mut self, all: impl Iterator<Item = (&'a str, &'a [u8])>) {
        for (name, value) in all {
            self.text(name.as_bytes());
            self.text(value);
        }
    }
}

/// Notes as they are read again.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    /// The next, which is a number.
    pub fn number(&mut self) -> Option<u64> {
        let (number, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(u64::from_le_bytes(*number))
    }

    /// The next, which is a text.
    pub fn text(&mut self) -> Option<&'a [u8]> {
        let (length, rest) = self.0.split_first_chunk()?;
        let (text, rest) = rest.split_at_checked(usize::try_from(u32::from_le_bytes(*length)).ok()?)?;
        self.0 = rest;
        Some(text)
    }

    /// The rest, which are names with their values.
    pub fn pairs(mut self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
        std::iter::from_fn(move || Some((self.text()?, self.text()?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_noted_is_read_again() {
        let mut notes = Notes::again(b"what was before".to_vec());
        notes.number(7);
        notes.text(b"a");
        notes.shown(&format_args!("{:03}", 5));
        notes.pairs([("b", b"c".as_slice()), ("d", b"")].into_iter());
        let all = notes.take();
        let mut read = Reader(&all);
        assert_eq!((read.number(), read.text(), read.text()), (Some(7), Some(b"a".as_slice()), Some(b"005".as_slice())));
        assert_eq!(read.pairs().collect::<Vec<_>>(), [(b"b".as_slice(), b"c".as_slice()), (b"d", b"")]);
        assert_eq!((Reader(b"abc").number(), Reader(&[9, 0, 0, 0, 1]).text()), (None, None));
    }
}
