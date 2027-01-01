// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Asking a name server for what the system's resolver does not tell: who
//! serves a zone, and the texts of a name.

use std::net::SocketAddr;
use std::time::Duration;

use beerus::{Code, Error, Result};
use kinetio::net::UdpSocket;
use kinetio::time::timeout;

use crate::domain::secret;

/// One question is asked this often before nobody is there.
const TRIES: usize = 3;
const PATIENCE: Duration = Duration::from_secs(2);
/// The largest answer that is taken, which is also what is announced.
const MOST: u16 = 1232;
/// More names than this lead in a circle.
const MOST_JUMPS: usize = 16;

/// What is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Record {
    /// The servers of a zone.
    Servers = 2,
    /// Texts.
    Texts = 16,
}

fn strange() -> Error {
    Error::new(Code::UNAVAILABLE, "the name server gave an answer that cannot be read")
}

fn question(id: [u8; 2], name: &str, record: Record) -> Result<Vec<u8>> {
    let mut out = id.to_vec();
    // One question, wanted from others too, and one extra record, which says
    // how large an answer may be.
    out.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
    for label in name.split('.') {
        let length = u8::try_from(label.len()).ok().filter(|n| (1..=63).contains(n));
        out.push(length.ok_or_else(|| Error::new(Code::INVALID, format!("{name:?} is no name")))?);
        out.extend(label.bytes());
    }
    out.push(0);
    out.extend((record as u16).to_be_bytes());
    out.extend([0, 1]);
    out.extend([0, 0, 41]);
    out.extend(MOST.to_be_bytes());
    out.extend([0; 6]);
    Ok(out)
}

/// An answer, and how far it was read.
struct Reader<'a> {
    all: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(count).ok_or_else(strange)?;
        let taken = self.all.get(self.at..end).ok_or_else(strange)?;
        self.at = end;
        Ok(taken)
    }

    fn number(&mut self) -> Result<u16> {
        self.take(2)?.try_into().map(u16::from_be_bytes).map_err(|_| strange())
    }

    fn name(&mut self) -> Result<String> {
        let mut labels = Vec::new();
        let (mut at, mut after, mut jumps) = (self.at, None, 0);
        loop {
            let length = *self.all.get(at).ok_or_else(strange)?;
            at += 1;
            match length {
                0 => break,
                1..=63 => {
                    let label = self.all.get(at..at + usize::from(length)).ok_or_else(strange)?;
                    labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                    at += usize::from(length);
                }
                192.. => {
                    let low = *self.all.get(at).ok_or_else(strange)?;
                    after = after.or(Some(at + 1));
                    at = usize::from(u16::from_be_bytes([length & 0x3f, low]));
                    jumps += 1;
                }
                _ => return Err(strange()),
            }
            if jumps > MOST_JUMPS || labels.len() > 128 {
                return Err(strange());
            }
        }
        self.at = after.unwrap_or(at);
        Ok(labels.join("."))
    }
}

/// What an answer to `asked` says; none when it is one to something else.
fn read(asked: &[u8], answer: &[u8], record: Record) -> Result<Option<Vec<String>>> {
    let mut reader = Reader { all: answer, at: 0 };
    let id = reader.take(2)?;
    let flags = reader.take(2)?;
    let (is_answer, code) = (flags.first().is_some_and(|f| f & 0x80 != 0), flags.last().map_or(0, |f| f & 0x0f));
    let (questions, answers) = (reader.number()?, reader.number()?);
    reader.take(4)?;
    if Some(id) != asked.get(..2) || !is_answer || questions != 1 {
        return Ok(None);
    }
    let mut own = Reader { all: asked, at: 12 };
    if reader.name()? != own.name()? || reader.take(4)? != own.take(4)? {
        return Ok(None);
    }
    match code {
        0 => {}
        // There is no such name.
        3 => return Ok(Some(Vec::new())),
        _ => return Err(Error::new(Code::UNAVAILABLE, format!("the name server refused to answer (code {code})"))),
    }
    let mut found = Vec::new();
    for _ in 0..answers {
        reader.name()?;
        let kind = reader.number()?;
        reader.take(6)?;
        let length = usize::from(reader.number()?);
        let end = reader.at + length;
        if kind == record as u16 {
            found.push(match record {
                Record::Servers => reader.name()?,
                Record::Texts => {
                    let mut text = Vec::new();
                    while reader.at < end {
                        let piece = usize::from(reader.take(1)?.first().copied().unwrap_or(0));
                        text.extend(reader.take(piece)?);
                    }
                    String::from_utf8_lossy(&text).into_owned()
                }
            });
        }
        reader.at = end;
    }
    Ok(Some(found))
}

async fn once(server: SocketAddr, name: &str, record: Record) -> Result<Vec<String>> {
    let asked = question(secret::random()?, name, record)?;
    let from = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(from)?;
    // Nobody else's answers arrive.
    socket.connect(server)?;
    socket.send(asked.clone()).await.0?;
    loop {
        // What is heard goes behind what the buffer holds already.
        let (length, buffer) = socket.recv(Vec::with_capacity(usize::from(MOST))).await;
        let answer = buffer.get(..length?).unwrap_or_default();
        if let Some(found) = read(&asked, answer, record)? {
            return Ok(found);
        }
    }
}

/// Asks `server` for the records of `name`; none when it has none.
///
/// # Errors
/// [`Code::UNAVAILABLE`] when there is no answer that can be read.
pub async fn look_up(server: SocketAddr, name: &str, record: Record) -> Result<Vec<String>> {
    for _ in 0..TRIES {
        if let Ok(found) = timeout(PATIENCE, once(server, name, record)).await {
            return found;
        }
    }
    Err(Error::new(Code::UNAVAILABLE, "the name server does not answer"))
}

#[cfg(test)]
pub mod tests {
    use std::net::UdpSocket as Blocking;
    use std::thread;

    use super::*;

    /// An answer to `asked` with `records`, whose names point at the one in
    /// the question.
    fn answer(asked: &[u8], records: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let end = asked.len() - 11;
        let mut out = asked.get(..end).unwrap_or_default().to_vec();
        out.splice(2..12, [0x81, 0x80, 0, 1, 0, u8::try_from(records.len()).unwrap_or(0), 0, 0, 0, 0]);
        for (kind, data) in records {
            out.extend([0xc0, 12]);
            out.extend(kind.to_be_bytes());
            out.extend([0, 1, 0, 0, 0, 60]);
            out.extend(u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
            out.extend(data);
        }
        out
    }

    fn labels(name: &str) -> Vec<u8> {
        let mut out: Vec<u8> =
            name.split('.').flat_map(|l| std::iter::once(u8::try_from(l.len()).unwrap_or(0)).chain(l.bytes())).collect();
        out.push(0);
        out
    }

    /// A name server that says `servers` of every zone and `text` of every
    /// name.
    pub fn name_server(servers: &[&str], text: &'static str) -> Result<SocketAddr> {
        let socket = Blocking::bind("127.0.0.1:0")?;
        let (at, servers) = (socket.local_addr()?, servers.iter().map(|s| (2, labels(s))).collect::<Vec<_>>());
        thread::spawn(move || {
            let mut asked = [0; 512];
            while let Ok((length, from)) = socket.recv_from(&mut asked) {
                let asked = asked.get(..length).unwrap_or_default();
                let is_text = asked.get(length - 15..length - 13) == Some(&[0, 16]);
                let halves = <[&str; 2]>::from(text.split_at(text.len() / 2));
                let texts = halves.iter().flat_map(|t| std::iter::once(u8::try_from(t.len()).unwrap_or(0)).chain(t.bytes()));
                let texts = [(5, labels("elsewhere.example")), (16, texts.collect())];
                // What is no answer to this is passed over.
                let _ = socket.send_to(&[0; 12], from);
                let _ = socket.send_to(&answer(asked, if is_text { &texts } else { &servers }), from);
            }
        });
        Ok(at)
    }

    #[test]
    fn a_name_server_is_asked_and_understood() -> Result<()> {
        let at = name_server(&["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"], "a challenge")?;
        let of = |name, record| kinetio::block_on(look_up(at, name, record));
        assert_eq!(of("example.com", Record::Servers)?, ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"]);
        assert_eq!(of("_acme-challenge.example.com", Record::Texts)?, ["a challenge"]);
        assert!(of("a..b", Record::Texts).is_err_and(|e| e.code == Code::INVALID));
        Ok(())
    }

    #[test]
    fn an_answer_that_leads_in_circles_or_ends_early_is_refused() -> Result<()> {
        let asked = question([1, 2], "example.com", Record::Servers)?;
        let whole = answer(&asked, &[(2, labels("a.b"))]);
        assert_eq!(read(&asked, &whole, Record::Servers)?, Some(vec!["a.b".to_owned()]));
        for end in 0..whole.len() {
            assert!(!matches!(read(&asked, whole.get(..end).unwrap_or_default(), Record::Servers), Ok(Some(_))), "{end}");
        }
        let at = u8::try_from(whole.len() - 5).unwrap_or(0);
        let circle = answer(&asked, &[(2, vec![0xc0, at, 0, 0, 0])]);
        assert!(read(&asked, &circle, Record::Servers).is_err());
        let other = answer(&question([1, 2], "example.org", Record::Servers)?, &[(2, labels("a.b"))]);
        assert_eq!(read(&asked, &other, Record::Servers)?, None);
        Ok(())
    }
}
