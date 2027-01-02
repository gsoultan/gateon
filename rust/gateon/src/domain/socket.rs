// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a client says over a `WebSocket` (RFC 6455), put together so that it
//! can be read before the backend does.
//!
//! The backend does not get the frames as they came, but each message as one
//! frame that is written anew. So it reads what was read here, however the
//! client cut it, and nothing but the message itself has to be held.

/// The close code for what is no `WebSocket`.
pub const BROKEN: u16 = 1002;
/// The one for what is refused.
pub const REFUSED: u16 = 1008;
/// The one for a message that is too large.
pub const LARGE: u16 = 1009;
/// The one for who is to come back later.
pub const BUSY: u16 = 1013;

const LAST: u8 = 0x80;
const RESERVED: u8 = 0x70;
const MASKED: u8 = 0x80;
const CONTINUED: u8 = 0;
const CLOSE: u8 = 8;
/// The most that a close, a ping or a pong holds.
const CONTROL: u64 = 125;
/// How long a head is at the most.
const HEAD: usize = 14;
/// A buffer that is kept for the next message. Connections are open for hours,
/// and say nothing most of the time.
const KEPT: usize = 4096;

/// A frame of which the head was read.
#[derive(Clone, Copy, Debug)]
struct Frame {
    opcode: u8,
    is_last: bool,
    key: [u8; 4],
    /// How much of it is still to come, and how much has.
    left: u64,
    at: usize,
}

/// A whole message, or why the client hangs up.
#[derive(Debug)]
pub struct Message {
    opcode: u8,
    key: [u8; 4],
    /// What it says.
    pub said: Vec<u8>,
}

impl Message {
    /// What an application gets of it: the first two bytes of a close are a
    /// number.
    pub fn is_empty(&self) -> bool {
        self.said.len() <= if self.opcode == CLOSE { 2 } else { 0 }
    }
}

/// What comes next.
#[derive(Debug)]
pub enum Next {
    /// More has to come first.
    More,
    /// This is to be read, and to be given to [`Messages::pass`] if it is good.
    Read(Message),
    /// A message is too large, and goes on unread.
    Unread,
}

/// What a client says, message by message.
#[derive(Debug, Default)]
pub struct Messages {
    most: usize,
    /// Whether one that is larger goes on unread.
    is_lenient: bool,
    head: [u8; HEAD],
    has: usize,
    frame: Option<Frame>,
    /// The kind of the message that has begun, and its key.
    begun: Option<(u8, [u8; 4])>,
    said: Vec<u8>,
    control: Vec<u8>,
    /// Whether the rest of the message goes on unread.
    is_passing: bool,
    /// Whether the client has hung up: what it says then is not for anybody.
    is_over: bool,
}

/// How long the head is that begins so.
fn length(second: u8) -> usize {
    6 + match second & !MASKED {
        126 => 2,
        127 => 8,
        _ => 0,
    }
}

fn mask(bytes: &mut [u8], key: [u8; 4], at: usize) {
    bytes.iter_mut().zip(key.iter().cycle().skip(at % 4)).for_each(|(byte, key)| *byte ^= key);
}

/// Writes the head of a frame.
fn begin(on: &mut Vec<u8>, first: u8, key: [u8; 4], length: u64) {
    on.push(first);
    match (u8::try_from(length), u16::try_from(length)) {
        (Ok(short @ 0..=125), _) => on.push(MASKED | short),
        (_, Ok(length)) => {
            on.push(MASKED | 126);
            on.extend(length.to_be_bytes());
        }
        _ => {
            on.push(MASKED | 127);
            on.extend(length.to_be_bytes());
        }
    }
    on.extend(key);
}

/// Writes a whole frame.
fn write(on: &mut Vec<u8>, first: u8, key: [u8; 4], said: &[u8]) {
    begin(on, first, key, said.len() as u64);
    let from = on.len();
    on.extend_from_slice(said);
    mask(on.get_mut(from..).unwrap_or_default(), key, 0);
}

impl Messages {
    /// Those of a client whose messages may have `most` bytes. Larger ones go
    /// on unread if `is_lenient`.
    pub fn new(most: usize, is_lenient: bool) -> Self {
        Self { most, is_lenient, ..Self::default() }
    }

    /// Reads on in `came`, and writes into `on` what needs nobody to read it.
    ///
    /// # Errors
    /// The close code, when it cannot go on.
    pub fn next(&mut self, came: &mut &[u8], on: &mut Vec<u8>) -> Result<Next, u16> {
        loop {
            if self.is_over {
                *came = &[];
                return Ok(Next::More);
            }
            let Some(mut frame) = self.frame else {
                if !self.fill(came) {
                    return Ok(Next::More);
                }
                if self.frame()? {
                    self.unread(on);
                    return Ok(Next::Unread);
                }
                if self.is_passing {
                    self.repeat(on);
                }
                continue;
            };
            let length = usize::try_from(frame.left).unwrap_or(usize::MAX).min(came.len());
            let (part, rest) = came.split_at_checked(length).unwrap_or((*came, &[]));
            *came = rest;
            self.take(&frame, part, on);
            frame.left -= part.len() as u64;
            frame.at = frame.at.wrapping_add(part.len());
            self.frame = Some(frame);
            if frame.left > 0 {
                return Ok(Next::More);
            }
            self.frame = None;
            if let Some(message) = self.end(&frame, on) {
                return Ok(Next::Read(message));
            }
        }
    }

    /// The backend may have this.
    pub fn pass(&mut self, mut message: Message, on: &mut Vec<u8>) {
        write(on, LAST | message.opcode, message.key, &message.said);
        if self.said.capacity() == 0 && message.said.capacity() <= KEPT {
            message.said.clear();
            self.said = message.said;
        }
    }

    /// Whether the head of the next frame is there.
    fn fill(&mut self, came: &mut &[u8]) -> bool {
        loop {
            // One without a mask is none, and nobody waits for it.
            let want = if self.has < 2 || self.head[1] & MASKED == 0 { 2 } else { length(self.head[1]) };
            if self.has == want {
                return true;
            }
            let Some((byte, rest)) = came.split_first() else { return false };
            if let Some(place) = self.head.get_mut(self.has) {
                *place = *byte;
            }
            (self.has, *came) = (self.has + 1, rest);
        }
    }

    /// Reads that head. Whether the message is too large from here on.
    fn frame(&mut self) -> Result<bool, u16> {
        let [first, second, long @ ..] = self.head;
        self.has = 0;
        let mut words = long.iter().copied();
        let mut number = |bytes: usize| words.by_ref().take(bytes).fold(0, |sum: u64, byte| sum << 8 | u64::from(byte));
        let left = match second & !MASKED {
            126 => number(2),
            127 => number(8),
            short => u64::from(short),
        };
        let key = std::array::from_fn(|_| words.next().unwrap_or_default());
        let (opcode, is_last) = (first & 0x0f, first & LAST != 0);
        let is_within = self.begun.is_some() || self.is_passing;
        let is_good = match opcode {
            CONTINUED => is_within,
            1 | 2 => !is_within,
            CLOSE..=10 => is_last && left <= CONTROL,
            _ => false,
        };
        // Nothing was agreed on that would use the reserved bits, and what a
        // client says is masked.
        if first & RESERVED != 0 || second & MASKED == 0 || left >> 63 != 0 || !is_good {
            return Err(BROKEN);
        }
        self.frame = Some(Frame { opcode, is_last, key, left, at: 0 });
        if opcode >= CLOSE || self.is_passing {
            return Ok(false);
        }
        if self.said.len() as u64 + left <= self.most as u64 {
            self.begun.get_or_insert((opcode, key));
            return Ok(false);
        }
        if self.is_lenient { Ok(true) } else { Err(LARGE) }
    }

    /// Lets go of what is held, and of the rest as it comes.
    fn unread(&mut self, on: &mut Vec<u8>) {
        if let Some((opcode, key)) = self.begun.take() {
            write(on, opcode, key, &self.said);
        }
        self.said = Vec::new();
        self.is_passing = true;
        self.repeat(on);
    }

    /// Writes the head of this frame as it came, if it is part of a message.
    fn repeat(&self, on: &mut Vec<u8>) {
        if let Some(frame) = self.frame.filter(|frame| frame.opcode < CLOSE) {
            begin(on, if frame.is_last { LAST } else { 0 } | frame.opcode, frame.key, frame.left);
        }
    }

    fn take(&mut self, frame: &Frame, part: &[u8], on: &mut Vec<u8>) {
        if frame.opcode < CLOSE && self.is_passing {
            return on.extend_from_slice(part);
        }
        let to = if frame.opcode < CLOSE { &mut self.said } else { &mut self.control };
        let from = to.len();
        to.extend_from_slice(part);
        mask(to.get_mut(from..).unwrap_or_default(), frame.key, frame.at);
    }

    /// A frame is whole, and perhaps what it is part of.
    fn end(&mut self, frame: &Frame, on: &mut Vec<u8>) -> Option<Message> {
        if frame.opcode >= CLOSE {
            let message = Message { opcode: frame.opcode, key: frame.key, said: std::mem::take(&mut self.control) };
            self.is_over = frame.opcode == CLOSE;
            // No application gets to see what a ping holds.
            if self.is_over && !message.is_empty() {
                return Some(message);
            }
            write(on, LAST | message.opcode, message.key, &message.said);
            return None;
        }
        if !frame.is_last {
            return None;
        }
        if std::mem::take(&mut self.is_passing) {
            return None;
        }
        let (opcode, key) = self.begun.take()?;
        let message = Message { opcode, key, said: std::mem::take(&mut self.said) };
        if message.is_empty() {
            self.pass(message, on);
            return None;
        }
        Some(message)
    }
}

/// A frame of the gateway's own that hangs up, and says why.
pub fn close(code: u16) -> Vec<u8> {
    let [high, low] = code.to_be_bytes();
    vec![LAST | CLOSE, 2, high, low]
}

#[cfg(test)]
pub(crate) const KEY: [u8; 4] = [9, 200, 3, 77];

/// A frame as a client sends it, of which this is the first byte.
#[cfg(test)]
pub(crate) fn frame(first: u8, said: &[u8]) -> Vec<u8> {
    let mut all = Vec::new();
    write(&mut all, first, KEY, said);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is read, and what the backend gets.
    type Came = (Vec<Vec<u8>>, Vec<u8>);

    fn hear(mut messages: Messages, all: &[u8], cut: usize) -> Result<Came, u16> {
        let (mut read, mut on) = (Vec::new(), Vec::new());
        for mut came in all.chunks(cut) {
            loop {
                match messages.next(&mut came, &mut on)? {
                    Next::More => break,
                    Next::Unread => read.push(b"unread".to_vec()),
                    Next::Read(message) => {
                        read.push(message.said.clone());
                        messages.pass(message, &mut on);
                    }
                }
            }
            assert!(came.is_empty());
        }
        Ok((read, on))
    }

    #[test]
    fn a_message_is_read_whole_however_it_is_cut() {
        let sent = [frame(1, b"UNI"), frame(0x89, b"ping"), frame(0, b""), frame(0x80, b"ON"), frame(0x82, b"two")].concat();
        let want = [frame(0x89, b"ping"), frame(0x81, b"UNION"), frame(0x82, b"two")].concat();
        for cut in 1..=sent.len() {
            let came = hear(Messages::new(5, false), &sent, cut);
            assert_eq!(came, Ok((vec![b"UNION".to_vec(), b"two".to_vec()], want.clone())), "{cut}");
        }
        for length in [0, 125, 126, 65_535, 65_536] {
            let (said, cut) = (vec![b'a'; length], 1000);
            let sent = frame(0x81, &said);
            let read = if length == 0 { Vec::new() } else { vec![said] };
            assert_eq!(hear(Messages::new(70_000, false), &sent, cut), Ok((read, sent)), "{length}");
        }
    }

    #[test]
    fn what_is_too_large_is_refused_or_goes_on_as_it_is() {
        let large = [frame(1, b"abc"), frame(0, b"def"), frame(0x8a, b""), frame(0x80, b"ghi"), frame(0x81, b"ok")].concat();
        for (sent, read) in
            [(large.clone(), vec![b"unread".to_vec(), b"ok".to_vec()]), (frame(0x82, b"abcdef"), vec![b"unread".to_vec()])]
        {
            for cut in 1..=sent.len() {
                assert_eq!(hear(Messages::new(5, false), &sent, cut), Err(LARGE));
                assert_eq!(hear(Messages::new(5, true), &sent, cut), Ok((read.clone(), sent.clone())), "{cut}");
            }
        }
        // A length is what the client says; nothing is set aside for it.
        let mut head = Vec::new();
        begin(&mut head, 0x82, KEY, 1 << 40);
        let mut messages = Messages::new(1 << 41, false);
        assert!(matches!(messages.next(&mut head.as_slice(), &mut Vec::new()), Ok(Next::More)));
        assert!(messages.said.capacity() < 100);
    }

    #[test]
    fn what_is_no_websocket_is_not_guessed_at() {
        let plain = vec![0x81, 1, b'a'];
        let mut endless = Vec::new();
        begin(&mut endless, 0x82, KEY, 1 << 63);
        for sent in [
            plain,
            endless,
            frame(0xc1, b"packed"),
            frame(0x83, b"a"),
            frame(0x8b, b"a"),
            frame(0x80, b"a"),
            frame(0x09, b"a"),
            frame(0x89, &[b'a'; 126]),
            [frame(1, b"a"), frame(0x81, b"b")].concat(),
            b"GET / HTTP/1.1\r\n".to_vec(),
        ] {
            assert_eq!(hear(Messages::new(1000, true), &sent, 3), Err(BROKEN), "{sent:?}");
        }
    }

    #[test]
    fn who_hangs_up_says_why_and_then_nothing() {
        let sent = [frame(0x88, b"\x03\xe8bye"), frame(0x81, b"more")].concat();
        assert_eq!(hear(Messages::new(9, false), &sent, 4), Ok((vec![b"\x03\xe8bye".to_vec()], frame(0x88, b"\x03\xe8bye"))));
        let sent = frame(0x88, b"\x03\xe8");
        assert_eq!(hear(Messages::new(9, false), &sent, 4), Ok((Vec::new(), sent)));
    }

    #[test]
    fn nothing_a_client_sends_gets_past_or_breaks_it() {
        let mut seed = 7_u32;
        let mut random = || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed.to_be_bytes()[0]
        };
        for round in 0..20_000 {
            let mut sent = Vec::new();
            for _ in 0..random() % 6 {
                let said: Vec<_> = (0..random() % 12).map(|_| random()).collect();
                let kind = [1, 2, 0, 0x80, 0x81, 0x82, 0x88, 0x89].get(usize::from(random() % 8));
                sent.extend(frame(kind.copied().unwrap_or(1), &said));
            }
            if random() < 60 && !sent.is_empty() {
                let at = usize::from(random()) % sent.len();
                sent.iter_mut().skip(at).take(1).for_each(|byte| *byte = random());
            }
            let one = hear(Messages::new(20, round % 2 == 0), &sent, 1);
            assert_eq!(one, hear(Messages::new(20, round % 2 == 0), &sent, 1 + usize::from(random())));
            if let Ok((read, on)) = one {
                assert!(read.iter().all(|said| said.len() <= 125));
                // Whoever reads what goes on reads the same.
                let again = hear(Messages::new(200, false), &on, 5);
                let is_all = read.iter().any(|said| said == b"unread");
                assert!(is_all || again == Ok((read, on)), "{sent:?}");
            }
        }
    }
}
