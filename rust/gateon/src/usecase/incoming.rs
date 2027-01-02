// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The body of a request: passed on as it comes, or held when something has
//! to see all of it first.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use data_encoding::BASE64;
use kinetio::time::timeout;
use kinetio_http::stream::BodyReader;

use super::forward::{Gone, Trouble};
use super::holding::{FREE, Share};
use crate::domain::sample::Sample;
use crate::domain::suspicion::entropy_of;

/// What came of holding a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// All of it is there.
    Whole,
    /// It is larger than it may be.
    TooLarge,
    /// The others take all the memory there is for that.
    NoRoom,
}

/// How much of a body is measured.
const MEASURED: u64 = 1024 * 1024;

/// A request's body.
#[derive(Debug)]
pub struct Incoming {
    /// Where the rest of it comes from, if there is any.
    reader: Option<BodyReader>,
    /// The most it may hold.
    most: u64,
    /// How much has come.
    seen: u64,
    /// When all of it has to be there, if it has to be.
    until: Option<Instant>,
    /// All of it, when it is held.
    held: Option<Vec<u8>>,
    /// How much of that is on its way.
    sent: usize,
    /// How often each byte is in the beginning of it, where somebody wants to
    /// know how even that is, and how even it may be.
    counts: Option<(Box<[u32; 256]>, f64)>,
    /// What did not fill a group of four, when it comes as text.
    text: Option<Vec<u8>>,
    /// Where its beginning is kept, if somebody wants to see that.
    sample: Option<Rc<RefCell<[Sample; 2]>>>,
}

impl Incoming {
    /// One that may have `most` bytes, and has to be there `within` a while:
    /// whoever sends it a byte at a time takes a place from somebody else.
    pub fn new(reader: BodyReader, most: u64, within: Duration) -> Self {
        Self {
            reader: Some(reader),
            most,
            until: Instant::now().checked_add(within),
            seen: 0,
            held: None,
            sent: 0,
            counts: None,
            text: None,
            sample: None,
        }
    }

    /// Has its beginning kept in the first of these.
    #[must_use]
    pub fn kept_in(mut self, samples: &Option<Rc<RefCell<[Sample; 2]>>>) -> Self {
        self.sample.clone_from(samples);
        self
    }

    /// One with nothing in it.
    pub fn nothing() -> Self {
        Self { reader: None, most: 0, until: None, seen: 0, held: None, sent: 0, counts: None, text: None, sample: None }
    }

    /// Sets the most it may hold.
    pub fn limit(&mut self, most: u64) {
        self.most = most;
    }

    /// Lets it take as long as it likes: it is one side of a conversation.
    pub fn relax(&mut self) {
        self.until = None;
    }

    /// Has its entropy measured, of which it may have `most` bits for a byte.
    pub fn measure(&mut self, most: f64) {
        let most = self.counts.as_ref().map_or(most, |(_, before)| most.min(*before));
        self.counts = Some((Box::new([0; 256]), most));
    }

    /// The entropy of what has come, if that is more than it may be.
    pub fn is_noise(&self) -> Option<f64> {
        let (counts, most) = self.counts.as_ref()?;
        Some(entropy_of(counts)).filter(|bits| bits > most)
    }

    fn count(&mut self, piece: &[u8]) {
        if let Some(samples) = &self.sample {
            samples.borrow_mut().iter_mut().take(1).for_each(|sample| sample.add(piece));
        }
        // The first million bytes tell enough.
        if let Some((counts, _)) = self.counts.as_mut().filter(|_| self.seen <= MEASURED) {
            for byte in piece {
                if let Some(count) = counts.get_mut(usize::from(*byte)) {
                    *count += 1;
                }
            }
        }
    }

    /// It comes as text, in base64, and is passed on as what that says.
    pub fn decode_text(&mut self) {
        self.text = Some(Vec::new());
    }

    /// Waits for all of it, and holds it. Nothing comes back when it is
    /// larger than `limit`; what has come of it is still passed on.
    ///
    /// # Errors
    /// When it is larger than any may be or no such body, or the client has
    /// gone.
    pub async fn hold(&mut self, limit: u64) -> Result<Option<&mut Vec<u8>>, Trouble> {
        let mut held = self.held.take().unwrap_or_default();
        while held.len() as u64 <= limit {
            if self.more(&mut held).await? == 0 {
                return Ok(Some(self.held.insert(held)));
            }
        }
        self.held = Some(held);
        Ok(None)
    }

    /// As [`Self::hold`], with the memory it takes counted in `share`, of
    /// which all may have `total` together. What has come of it is passed on
    /// even if it is not whole.
    ///
    /// # Errors
    /// As [`Self::hold`].
    pub async fn hold_within(&mut self, limit: u64, (share, total): (&mut Share<'_>, u64)) -> Result<Held, Trouble> {
        let mut most = limit.min(FREE);
        while self.hold(most).await?.is_none() {
            if most == limit {
                return Ok(Held::TooLarge);
            }
            let more = (most * 2).min(limit) - most;
            if !share.grow(more, total) {
                return Ok(Held::NoRoom);
            }
            most += more;
        }
        Ok(Held::Whole)
    }

    /// How much of it has come.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// How much is held.
    pub fn held(&self) -> usize {
        self.held.as_ref().map_or(0, Vec::len)
    }

    /// Takes what is held out, until it is put back.
    pub fn take(&mut self) -> Vec<u8> {
        self.held.take().unwrap_or_default()
    }

    /// Puts it back, or something else in its place.
    pub fn put(&mut self, held: Vec<u8>) {
        self.held = Some(held);
    }

    /// Starts again from its beginning, which has to be held.
    pub fn rewind(&mut self) {
        self.sent = 0;
    }

    async fn more(&mut self, to: &mut Vec<u8>) -> Result<usize, Trouble> {
        loop {
            let before = to.len();
            let Some(reader) = &mut self.reader else { return Ok(0) };
            let reading = reader.read(self.text.as_mut().unwrap_or(to));
            let read = match self.until {
                Some(until) => {
                    timeout(until.saturating_duration_since(Instant::now()), reading).await.map_err(|_| Trouble::Slow)?
                }
                None => reading.await,
            };
            let read = read.map_err(|_| Trouble::Left)?;
            self.seen = self.seen.saturating_add(read as u64);
            if self.seen > self.most {
                return Err(Trouble::TooLarge);
            }
            match &mut self.text {
                None => {
                    self.count(to.get(before..).unwrap_or_default());
                    return Ok(read);
                }
                Some(text) if read == 0 => return if text.is_empty() { Ok(0) } else { Err(Trouble::Garbled) },
                Some(text) => decode(text, to)?,
            }
            if to.len() > before {
                self.count(to.get(before..).unwrap_or_default());
                return Ok(to.len() - before);
            }
        }
    }

    /// Adds what comes next to `to`. None once that was all.
    ///
    /// # Errors
    /// As [`Self::hold`].
    pub async fn read(&mut self, to: &mut Vec<u8>) -> Result<usize, Trouble> {
        if let Some(rest) = self.held.as_deref().and_then(|held| held.get(self.sent..)).filter(|rest| !rest.is_empty()) {
            to.extend_from_slice(rest);
            self.sent += rest.len();
            return Ok(rest.len());
        }
        self.more(to).await
    }

    /// As [`Self::read`], for what a client says in another protocol.
    ///
    /// # Errors
    /// When it has gone.
    pub async fn read_on(&mut self, to: &mut Vec<u8>) -> Result<usize, Gone> {
        let Some(reader) = &mut self.reader else { return Ok(0) };
        let read = reader.read(to).await.map_err(|_| Gone)?;
        self.seen = self.seen.saturating_add(read as u64);
        Ok(read)
    }
}

/// Reads the groups of four that are whole. Each message may have been
/// written by itself, and padded.
fn decode(text: &mut Vec<u8>, to: &mut Vec<u8>) -> Result<(), Trouble> {
    let whole = text.len() - text.len() % 4;
    for group in text.get(..whole).unwrap_or_default().chunks(4) {
        let mut three = [0; 3];
        let length = BASE64.decode_mut(group, &mut three).map_err(|_| Trouble::Garbled)?;
        to.extend_from_slice(three.get(..length).unwrap_or_default());
    }
    text.drain(..whole);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_is_told_from_a_text() {
        let measured = |bytes: &[u8]| {
            let mut body = Incoming::nothing();
            body.measure(7.5);
            body.measure(7.9);
            body.count(bytes);
            body.is_noise()
        };
        let even: Vec<u8> = (0..=u8::MAX).cycle().take(4096).collect();
        assert_eq!(measured(&even), Some(8.0));
        assert_eq!(measured(b""), None);
        assert_eq!(measured("{\"name\":\"a text like any other\"}".repeat(50).as_bytes()), None);
        // Of 200 different bytes: more than the stricter of both allows.
        let most: Vec<u8> = (0..200).cycle().take(4000).collect();
        assert!(measured(&most).is_some_and(|bits| bits < 7.9));
    }

    #[test]
    fn text_is_read_however_it_was_cut() {
        for cut in 0..13 {
            let (mut text, mut read) = (Vec::new(), Vec::new());
            let (one, two) = b"aGk=AAECAwQ=".split_at(cut.min(12));
            for part in [one, two] {
                text.extend_from_slice(part);
                assert!(decode(&mut text, &mut read).is_ok());
            }
            assert_eq!((text.len(), read.as_slice()), (0, b"hi\0\x01\x02\x03\x04".as_slice()), "{cut}");
        }
        assert!(decode(&mut b"a-b_".to_vec(), &mut Vec::new()).is_err());
    }
}
