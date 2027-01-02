// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Asking a name server for what the system's resolver does not tell: who
//! serves a zone, the texts of a name, and where a service is.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use beerus::{Code, Error, Result};
use kinetio::net::{TcpStream, UdpSocket};
use kinetio::time::timeout;

use crate::domain::secret;

/// One question is asked this often before nobody is there.
const TRIES: usize = 3;
const PATIENCE: Duration = Duration::from_secs(2);
/// The largest answer that is taken, which is also what is announced.
const MOST: u16 = 1232;
/// More names than this lead in a circle.
const MOST_JUMPS: usize = 16;
/// More hosts than this do not answer to one name.
const MOST_NEARBY: usize = 1024;

/// What is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Record {
    /// The addresses of a host, of the old kind.
    Addresses = 1,
    /// The servers of a zone.
    Servers = 2,
    /// Texts.
    Texts = 16,
    /// Where a service is: each as `priority weight port host`.
    Places = 33,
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
                Record::Addresses => {
                    let four = <[u8; 4]>::try_from(reader.take(4)?).map_err(|_| strange())?;
                    Ipv4Addr::from(four).to_string()
                }
                Record::Places => {
                    let (priority, weight, port) = (reader.number()?, reader.number()?, reader.number()?);
                    format!("{priority} {weight} {port} {}", reader.name()?)
                }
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
        // It says so when there is more than one datagram holds.
        if answer.get(..2) == asked.get(..2) && answer.get(2).is_some_and(|flags| flags & 2 != 0) {
            return whole(server, &asked, record).await;
        }
        if let Some(found) = read(&asked, answer, record)? {
            return Ok(found);
        }
    }
}

/// Asks over TCP, where an answer has no end but its own.
async fn whole(server: SocketAddr, asked: &[u8], record: Record) -> Result<Vec<String>> {
    let stream = TcpStream::connect(server).await?;
    let mut out = u16::try_from(asked.len()).map_err(|_| strange())?.to_be_bytes().to_vec();
    out.extend_from_slice(asked);
    stream.write_all(out).await.0?;
    let mut got = Vec::new();
    loop {
        let length = got.first_chunk::<2>().map(|length| usize::from(u16::from_be_bytes(*length)) + 2);
        if let Some(answer) = length.and_then(|length| got.get(2..length)) {
            return read(asked, answer, record)?.ok_or_else(strange);
        }
        let (read, piece) = stream.read(Vec::with_capacity(4096)).await;
        let piece = piece.get(..read?).unwrap_or_default();
        if piece.is_empty() {
            return Err(strange());
        }
        got.extend_from_slice(piece);
    }
}

/// Where hosts answer for themselves.
pub const NEARBY: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353);

/// Asks the hosts on the same network who is `name`, and takes what comes
/// within `patience`.
///
/// # Errors
/// When nothing can be asked.
pub async fn look_around(at: SocketAddr, name: &str, patience: Duration) -> Result<Vec<String>> {
    let asked = question(secret::random()?, name, Record::Addresses)?;
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.send_to(asked.clone(), at).await.0?;
    let mut found = Vec::new();
    let all = async {
        loop {
            let (got, buffer) = socket.recv_from(Vec::with_capacity(usize::from(MOST))).await;
            let Ok((length, _)) = got else { return };
            // What is no answer to this is somebody else's.
            if let Ok(Some(more)) = read(&asked, buffer.get(..length).unwrap_or_default(), Record::Addresses) {
                found.extend(more);
            }
            if found.len() > MOST_NEARBY {
                return;
            }
        }
    };
    // There is no last one to wait for.
    let _ = timeout(patience, all).await;
    Ok(found)
}

/// Whom this host asks for names, and what it tries them with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolver {
    /// The servers, the first first.
    pub servers: Vec<SocketAddr>,
    search: Vec<String>,
    dots: usize,
}

impl Resolver {
    /// One that asks this server for names as they are.
    #[cfg(test)]
    pub fn at(server: SocketAddr) -> Self {
        Self { servers: vec![server], search: Vec::new(), dots: 1 }
    }

    /// The host's own.
    pub fn own() -> Self {
        Self::read(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default())
    }

    fn read(text: &str) -> Self {
        let mut own = Self { servers: Vec::new(), search: Vec::new(), dots: 1 };
        for line in text.lines() {
            let mut words = line.split_whitespace();
            match words.next() {
                Some("nameserver") => {
                    let at = words.next().and_then(|at| at.parse::<IpAddr>().ok()).filter(|at| !at.is_unspecified());
                    own.servers.extend(at.map(|at| SocketAddr::new(at, 53)));
                }
                Some("search" | "domain") => own.search = words.map(|name| name.trim_matches('.').to_owned()).collect(),
                Some("options") => {
                    let dots = words.find_map(|word| word.strip_prefix("ndots:")?.parse().ok());
                    own.dots = dots.unwrap_or(own.dots);
                }
                _ => {}
            }
        }
        own
    }

    /// What `name` may be short for, in the order in which it is tried.
    fn names(&self, name: &str) -> Vec<String> {
        let longer = self.search.iter().filter(|domain| !domain.is_empty()).map(|domain| format!("{name}.{domain}"));
        let mut all: Vec<String> = longer.collect();
        let at = if name.matches('.').count() >= self.dots { 0 } else { all.len() };
        all.insert(at, name.to_owned());
        all
    }

    /// The records of `name`, from the first server that answers; none when
    /// it has none.
    ///
    /// # Errors
    /// [`Code::UNAVAILABLE`] when none of them does.
    pub async fn look_up(&self, name: &str, record: Record) -> Result<Vec<String>> {
        let mut last = Error::new(Code::UNAVAILABLE, "this host has no name server");
        'servers: for server in &self.servers {
            for name in self.names(name) {
                match look_up(*server, &name, record).await {
                    Ok(found) if found.is_empty() => {}
                    Ok(found) => return Ok(found),
                    Err(e) => {
                        last = e;
                        continue 'servers;
                    }
                }
            }
            return Ok(Vec::new());
        }
        Err(last)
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
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket as Blocking};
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

    /// What an `SRV` record holds.
    pub fn place(priority: u16, weight: u16, port: u16, host: &str) -> Vec<u8> {
        [priority, weight, port].into_iter().flat_map(u16::to_be_bytes).chain(labels(host)).collect()
    }

    /// A name server that has `records` for the names that start with
    /// `start`, and too many of them for one datagram.
    pub fn crowded(start: &'static str, records: Vec<(u16, Vec<u8>)>) -> Result<SocketAddr> {
        let stream = TcpListener::bind("127.0.0.1:0")?;
        let at = stream.local_addr()?;
        let socket = Blocking::bind(at)?;
        let begins = |asked: &[u8]| asked.get(13..).is_some_and(|name| name.starts_with(start.as_bytes()));
        thread::spawn(move || {
            let mut asked = [0; 512];
            while let Ok((length, from)) = socket.recv_from(&mut asked) {
                let asked = asked.get(..length).unwrap_or_default();
                let mut short = answer(asked, &[]);
                if let Some(flags) = short.get_mut(2).filter(|_| begins(asked)) {
                    *flags |= 2;
                }
                let _ = socket.send_to(&short, from);
            }
        });
        thread::spawn(move || {
            for one in stream.incoming() {
                let (Ok(mut one), mut asked) = (one, [0; 512]) else { return };
                let Ok(length) = one.read(&mut asked) else { continue };
                let whole = answer(asked.get(2..length).unwrap_or_default(), &records);
                let length = u16::try_from(whole.len()).unwrap_or(0).to_be_bytes();
                let _ = (one.write_all(&length), one.write_all(&whole));
            }
        });
        Ok(at)
    }

    #[test]
    fn more_than_a_datagram_holds_is_asked_for_over_tcp() -> Result<()> {
        let names: Vec<String> = (0..200).map(|n| format!("pod-{n}.app.example")).collect();
        let records = names.iter().map(|name| (33, place(1, 2, 80, name))).collect();
        let at = crowded("_http", records)?;
        let found = kinetio::block_on(look_up(at, "_http._tcp.app", Record::Places))?;
        assert_eq!(found, names.iter().map(|name| format!("1 2 80 {name}")).collect::<Vec<_>>());
        assert!(kinetio::block_on(look_up(at, "other.app", Record::Places))?.is_empty());
        Ok(())
    }

    #[test]
    fn hosts_answer_for_themselves() -> Result<()> {
        let socket = Blocking::bind("127.0.0.1:0")?;
        let at = socket.local_addr()?;
        thread::spawn(move || {
            let mut asked = [0; 512];
            let Ok((length, from)) = socket.recv_from(&mut asked) else { return };
            let asked = asked.get(..length).unwrap_or_default();
            for ip in [[10, 0, 0, 1], [10, 0, 0, 2]] {
                let _ = (socket.send_to(&[1; 30], from), socket.send_to(&answer(asked, &[(1, ip.to_vec())]), from));
            }
        });
        let found = kinetio::block_on(look_around(at, "app.local", Duration::from_millis(300)))?;
        assert_eq!(found, ["10.0.0.1", "10.0.0.2"]);
        Ok(())
    }

    #[test]
    fn a_short_name_is_tried_with_the_domains_of_this_host() {
        let text = "# by hand\nnameserver 10.0.0.10\nnameserver ::1\nnameserver 0.0.0.0\nsearch svc.local local.\noptions ndots:3 edns0\n";
        let own = Resolver::read(text);
        assert_eq!(own.servers.iter().map(ToString::to_string).collect::<Vec<_>>(), ["10.0.0.10:53", "[::1]:53"]);
        assert_eq!(own.names("_http._tcp.app"), ["_http._tcp.app.svc.local", "_http._tcp.app.local", "_http._tcp.app"]);
        let whole = "_http._tcp.app.example";
        assert_eq!(own.names(whole).first().map(String::as_str), Some(whole));
    }

    #[test]
    fn a_server_that_is_gone_is_passed_over() -> Result<()> {
        let there = name_server(&["ada.ns.cloudflare.com"], "")?;
        let gone = Blocking::bind("127.0.0.1:0")?.local_addr()?;
        let own = Resolver { servers: vec![gone, there], ..Resolver::at(there) };
        assert_eq!(kinetio::block_on(own.look_up("a.example", Record::Servers))?, ["ada.ns.cloudflare.com"]);
        let none = Resolver { servers: Vec::new(), ..own };
        assert!(kinetio::block_on(none.look_up("a.example", Record::Servers)).is_err());
        Ok(())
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
