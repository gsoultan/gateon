// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The body of a request: passed on as it comes, or held when something has
//! to see all of it first.

use data_encoding::BASE64;
use kinetio_http::stream::BodyReader;

use super::forward::{Gone, Trouble};

/// A request's body.
#[derive(Debug)]
pub struct Incoming {
    /// Where the rest of it comes from, if there is any.
    reader: Option<BodyReader>,
    /// The most it may hold.
    most: u64,
    /// How much has come.
    seen: u64,
    /// All of it, when it is held.
    held: Option<Vec<u8>>,
    /// How much of that is on its way.
    sent: usize,
    /// What did not fill a group of four, when it comes as text.
    text: Option<Vec<u8>>,
}

impl Incoming {
    /// One that may have `most` bytes.
    pub fn new(reader: BodyReader, most: u64) -> Self {
        Self { reader: Some(reader), most, seen: 0, held: None, sent: 0, text: None }
    }

    /// One with nothing in it.
    pub fn nothing() -> Self {
        Self { reader: None, most: 0, seen: 0, held: None, sent: 0, text: None }
    }

    /// Sets the most it may hold.
    pub fn limit(&mut self, most: u64) {
        self.most = most;
    }

    /// It comes as text, in base64, and is passed on as what that says.
    pub fn decode_text(&mut self) {
        self.text = Some(Vec::new());
    }

    /// Waits for all of it, and holds it. Nothing comes back when it is
    /// larger than `limit`; what has come of it is still passed on.
    ///
    /// # Errors
    /// When it is larger than any may be, or the client has gone.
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

    /// Starts again from its beginning, which has to be held.
    pub fn rewind(&mut self) {
        self.sent = 0;
    }

    async fn more(&mut self, to: &mut Vec<u8>) -> Result<usize, Trouble> {
        loop {
            let before = to.len();
            let Some(reader) = &mut self.reader else { return Ok(0) };
            let read = match &mut self.text {
                Some(text) => reader.read(text).await,
                None => reader.read(to).await,
            };
            let read = read.map_err(|_| Trouble::Left)?;
            self.seen = self.seen.saturating_add(read as u64);
            if self.seen > self.most {
                return Err(Trouble::TooLarge);
            }
            match &mut self.text {
                None => return Ok(read),
                Some(text) if read == 0 => return if text.is_empty() { Ok(0) } else { Err(Trouble::Left) },
                Some(text) => decode(text, to)?,
            }
            if to.len() > before {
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
        match &mut self.reader {
            Some(reader) => reader.read(to).await.map_err(|_| Gone),
            None => Ok(0),
        }
    }
}

/// Reads the groups of four that are whole. Each message may have been
/// written by itself, and padded.
fn decode(text: &mut Vec<u8>, to: &mut Vec<u8>) -> Result<(), Trouble> {
    let whole = text.len() - text.len() % 4;
    for group in text.get(..whole).unwrap_or_default().chunks(4) {
        let mut three = [0; 3];
        let length = BASE64.decode_mut(group, &mut three).map_err(|_| Trouble::Left)?;
        to.extend_from_slice(three.get(..length).unwrap_or_default());
    }
    text.drain(..whole);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
