// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is done to the body of an answer as it goes by.

use std::cell::Cell;
use std::io::Write;
use std::rc::Rc;

use data_encoding::BASE64;
use flate2::{Compress, Compression, Crc, FlushCompress, Status};
use kinetio_http::HeaderList;

/// How hard an answer is compressed: harder costs more than it saves on
/// anything that is made for one client.
const LEVEL: u32 = 5;
/// The head of a gzip stream: deflated, of no time and no name.
const GZIP: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];

/// Compresses what goes by. It is used for one answer after another, and
/// takes its quarter of a megabyte once.
pub struct Gzip {
    deflate: Compress,
    crc: Crc,
    has_begun: bool,
}

impl Default for Gzip {
    fn default() -> Self {
        Self { deflate: Compress::new(Compression::new(LEVEL), false), crc: Crc::new(), has_begun: false }
    }
}

impl Gzip {
    fn add(&mut self, mut piece: &[u8], out: &mut Vec<u8>, how: FlushCompress) {
        if !std::mem::replace(&mut self.has_begun, true) {
            out.extend_from_slice(&GZIP);
        }
        self.crc.update(piece);
        loop {
            // There is always room, and then the stream goes on until it has
            // taken everything and left nothing behind.
            out.reserve(piece.len() / 2 + 1024);
            let before = self.deflate.total_in();
            let status = self.deflate.compress_vec(piece, out, how);
            let taken = usize::try_from(self.deflate.total_in() - before).unwrap_or(usize::MAX);
            piece = piece.get(taken..).unwrap_or_default();
            let is_over = piece.is_empty() && out.len() < out.capacity();
            match status {
                Ok(Status::Ok) if how == FlushCompress::Finish || !is_over => {}
                Ok(_) | Err(_) => return,
            }
        }
    }

    fn end(&mut self, out: &mut Vec<u8>) {
        self.add(b"", out, FlushCompress::Finish);
        out.extend_from_slice(&self.crc.sum().to_le_bytes());
        out.extend_from_slice(&self.crc.amount().to_le_bytes());
        self.deflate.reset();
        self.crc.reset();
        self.has_begun = false;
    }
}

/// One of the places there are for what takes much memory, until this is
/// dropped.
#[derive(Debug, Default)]
pub struct Place(Rc<Cell<usize>>);

impl Place {
    /// A place, if fewer than `most` are taken.
    pub fn of(taken: &Rc<Cell<usize>>, most: usize) -> Option<Self> {
        (taken.get() < most).then(|| {
            taken.set(taken.get() + 1);
            Self(taken.clone())
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

/// Something that compresses with Brotli, in a place it has for that.
pub struct Brotli {
    to: brotli::CompressorWriter<Vec<u8>>,
    _place: Place,
}

/// Something that changes a body.
pub enum Filter {
    /// It is another one.
    Page(String),
    /// A text in it is replaced.
    Replace {
        /// What is looked for.
        search: Vec<u8>,
        /// What is there instead.
        with: Vec<u8>,
        /// What may be the beginning of it.
        rest: Vec<u8>,
    },
    /// Something is put at the end of a page, if it is a whole one.
    Lure {
        /// What is.
        lure: String,
        /// What may be the beginning of the page's end.
        last: Vec<u8>,
        /// Whether that has been seen.
        is_page: bool,
    },
    /// It is compressed with gzip. Each piece is sent on its own when it
    /// `is_live`.
    Gzip(Box<Gzip>, bool),
    /// As above, with Brotli.
    Brotli(Box<Brotli>, bool),
    /// It is for gRPC-Web, where what follows the body is its last message.
    Messages {
        /// Whether it is sent as text.
        is_text: bool,
    },
}

impl Filter {
    /// Replaces `search` by `with`.
    pub fn replace(search: &str, with: &str) -> Self {
        Self::Replace { search: search.into(), with: with.into(), rest: Vec::new() }
    }

    /// With Brotli, at what it costs about as much as gzip.
    pub fn brotli(is_live: bool, place: Place) -> Self {
        let to = brotli::CompressorWriter::new(Vec::new(), 4096, 4, 18);
        Self::Brotli(Box::new(Brotli { to, _place: place }), is_live)
    }

    /// Whether it makes it smaller.
    pub fn is_packing(&self) -> bool {
        matches!(self, Self::Gzip(..) | Self::Brotli(..))
    }

    /// Changes a piece.
    pub fn piece(&mut self, piece: &mut Vec<u8>) {
        match self {
            Self::Page(_) => piece.clear(),
            Self::Replace { search, with, rest } => replace(search, with, rest, piece),
            Self::Lure { last, is_page, .. } => *is_page = *is_page || ends(last, piece),
            Self::Gzip(gzip, is_live) => {
                let mut out = Vec::with_capacity(piece.len() / 2);
                gzip.add(piece, &mut out, if *is_live { FlushCompress::Sync } else { FlushCompress::None });
                *piece = out;
            }
            // It writes to memory, which does not fail.
            Self::Brotli(brotli, is_live) => {
                let _ = brotli.to.write_all(piece);
                if *is_live {
                    let _ = brotli.to.flush();
                }
                *piece = std::mem::take(brotli.to.get_mut());
            }
            // Every piece is padded, and is read by itself: none waits for
            // the next.
            Self::Messages { is_text: true } => *piece = BASE64.encode(piece).into_bytes(),
            Self::Messages { is_text: false } => {}
        }
    }

    /// What comes last, after the `piece` that filters before this one had
    /// left.
    pub fn end(mut self, piece: &mut Vec<u8>, trailers: &mut Option<HeaderList>) -> Option<Gzip> {
        if let Self::Messages { .. } = &self {
            last_message(trailers.take(), piece);
        }
        self.piece(piece);
        match self {
            Self::Page(page) => *piece = page.into_bytes(),
            Self::Replace { mut rest, .. } => piece.append(&mut rest),
            // A browser puts what follows a page's end in the page. Nowhere
            // else can it be told from a text in a script.
            Self::Lure { lure, is_page: true, .. } => piece.extend_from_slice(lure.as_bytes()),
            Self::Lure { .. } => {}
            Self::Gzip(mut gzip, _) => {
                gzip.end(piece);
                return Some(*gzip);
            }
            Self::Brotli(brotli, _) => piece.extend_from_slice(&brotli.to.into_inner()),
            Self::Messages { .. } => {}
        }
        None
    }
}

/// Replaces a text in what goes by. What may be the beginning of one waits
/// for what comes next.
fn replace(search: &[u8], with: &[u8], rest: &mut Vec<u8>, piece: &mut Vec<u8>) {
    rest.append(piece);
    let mut from = 0;
    while let Some(at) = rest.get(from..).and_then(|rest| rest.windows(search.len()).position(|part| part == search)) {
        piece.extend_from_slice(rest.get(from..from + at).unwrap_or_default());
        piece.extend_from_slice(with);
        from += at + search.len();
    }
    let left = rest.get(from..).unwrap_or_default();
    let most = left.len().min(search.len().saturating_sub(1));
    let is_begun = |length: &usize| search.get(..*length).is_some_and(|start| left.ends_with(start));
    let waiting = (1..=most).rev().find(is_begun).unwrap_or(0);
    let done = rest.len() - waiting;
    piece.extend_from_slice(rest.get(from..done).unwrap_or_default());
    rest.drain(..done);
}

/// Whether the end of a page goes by.
fn ends(last: &mut Vec<u8>, piece: &[u8]) -> bool {
    const END: &[u8] = b"</body";
    let is_end = |text: &[u8]| text.windows(END.len()).any(|part| part.eq_ignore_ascii_case(END));
    let most = END.len() - 1;
    last.extend_from_slice(piece.get(..piece.len().min(most)).unwrap_or_default());
    let is_here = is_end(last) || is_end(piece);
    if let Some(end) = piece.len().checked_sub(most).and_then(|from| piece.get(from..)) {
        last.clear();
        last.extend_from_slice(end);
    }
    last.drain(..last.len().saturating_sub(most));
    is_here
}

/// gRPC-Web has no place for what follows a body, and sends it as a message
/// of its own, which bit 7 of its first byte tells from the others.
fn last_message(trailers: Option<HeaderList>, out: &mut Vec<u8>) {
    let mut text = String::new();
    for (name, value) in trailers.iter().flat_map(HeaderList::iter) {
        text.extend(name.chars().map(|c| c.to_ascii_lowercase()));
        text.extend([": ", value, "\r\n"]);
    }
    out.push(0x80);
    out.extend_from_slice(&u32::try_from(text.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    /// What comes out for these pieces.
    fn through(mut filter: Filter, pieces: &[&[u8]]) -> (Vec<u8>, Option<Gzip>) {
        let mut all = Vec::new();
        for piece in pieces {
            let mut piece = piece.to_vec();
            filter.piece(&mut piece);
            all.append(&mut piece);
        }
        let mut last = Vec::new();
        let gzip = filter.end(&mut last, &mut None);
        all.append(&mut last);
        (all, gzip)
    }

    #[test]
    fn a_text_is_found_wherever_a_body_is_cut() {
        let text = b"ab aab xaba aaab";
        for cut in 0..text.len() {
            let (one, two) = text.split_at(cut);
            assert_eq!(through(Filter::replace("aab", "-"), &[one, two]).0, b"ab - xaba a-", "{cut}");
        }
        assert_eq!(through(Filter::replace("aa", "aaa"), &[b"aaa", b"aa"]).0, b"aaaaaaa");
        assert_eq!(through(Filter::Page("x".into()), &[b"secret"]).0, b"x");
    }

    #[test]
    fn a_page_gets_something_at_its_end_wherever_it_is_cut() {
        let lure = || Filter::Lure { lure: "+".into(), last: Vec::new(), is_page: false };
        let page = b"<p>a</p></BODY></html>";
        for cut in 0..page.len() {
            let (one, two) = page.split_at(cut);
            assert_eq!(through(lure(), &[one, two]).0, b"<p>a</p></BODY></html>+", "{cut}");
        }
        let single: Vec<&[u8]> = page.chunks(1).collect();
        assert!(through(lure(), &single).0.ends_with(b"+"));
        assert_eq!(through(lure(), &[b"<li>part of a page</li>"]).0, b"<li>part of a page</li>");
    }

    #[test]
    fn what_is_compressed_can_be_read_again() -> std::io::Result<()> {
        let large: Vec<u8> = (0..300_000u32).flat_map(|n| (n.wrapping_mul(2_654_435_761) >> 24).to_le_bytes()).collect();
        let mut gzip = Some(Gzip::default());
        for is_live in [false, true] {
            for pieces in [&[][..], &[&b"hello"[..]], &[&large[..], b"", &large]] {
                let (all, back) = through(Filter::Gzip(Box::new(gzip.take().unwrap_or_default()), is_live), pieces);
                gzip = back;
                let mut read = Vec::new();
                flate2::read::GzDecoder::new(&all[..]).read_to_end(&mut read)?;
                assert!(read == pieces.concat());
                let (all, _) = through(Filter::brotli(is_live, Place::default()), pieces);
                read.clear();
                brotli::Decompressor::new(&all[..], 4096).read_to_end(&mut read)?;
                assert!(read == pieces.concat());
            }
        }
        // A piece that is live can be read before the next comes.
        let (mut filter, mut piece, mut read) = (Filter::Gzip(Box::default(), true), b"now".to_vec(), [0; 3]);
        filter.piece(&mut piece);
        flate2::read::GzDecoder::new(&piece[..]).read_exact(&mut read)?;
        assert_eq!(&read, b"now");
        Ok(())
    }

    #[test]
    fn how_a_call_went_is_the_last_message() {
        let mut trailers = HeaderList::new();
        assert!(trailers.insert("Grpc-Status", "0").is_ok());
        let (mut out, mut text) = (Vec::new(), Vec::new());
        Filter::Messages { is_text: false }.end(&mut out, &mut Some(trailers));
        assert_eq!(out, b"\x80\0\0\0\x10grpc-status: 0\r\n");
        Filter::Messages { is_text: true }.end(&mut text, &mut None);
        assert_eq!(text, b"gAAAAAA=");
    }
}
