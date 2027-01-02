// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reading what the children of a node in `ZooKeeper` hold: no more of its
//! protocol than that takes.

use beerus::{Code, Error, Result};

use super::line::{Judge, Line};

/// The longest answer. A node holds a megabyte at most.
const MOST: usize = 4 * 1024 * 1024;
/// How many questions are open at once.
const AT_ONCE: usize = 64;
/// How long the server keeps the session of somebody who has gone.
const SESSION_MS: i32 = 10_000;

const GET_DATA: i32 = 4;
const GET_CHILDREN: i32 = 8;
const CLOSE: i32 = -11;
/// There is no such node.
const NO_NODE: i32 = -101;

fn strange() -> Error {
    Error::new(Code::UNAVAILABLE, "the server does not answer as ZooKeeper does")
}

/// Takes `count` bytes off the front.
fn take<'a>(from: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
    let (taken, rest) = from.split_at_checked(count).ok_or_else(strange)?;
    *from = rest;
    Ok(taken)
}

fn number(from: &mut &[u8]) -> Result<i32> {
    take(from, 4)?.try_into().map(i32::from_be_bytes).map_err(|_| strange())
}

/// Bytes with their length before them. It is -1 for none.
fn bytes<'a>(from: &mut &'a [u8]) -> Result<&'a [u8]> {
    let length = number(from)?.max(0);
    take(from, usize::try_from(length).map_err(|_| strange())?)
}

fn with_length(content: &[u8]) -> Result<Vec<u8>> {
    let length = i32::try_from(content.len()).map_err(|_| strange())?;
    Ok([&length.to_be_bytes(), content].concat())
}

/// A question, as it is sent. The last byte is for no wish to be told of
/// changes.
fn question(number: i32, kind: i32, path: &str) -> Result<Vec<u8>> {
    let mut out = [number.to_be_bytes(), kind.to_be_bytes()].concat();
    if kind != CLOSE {
        out.extend(with_length(path.as_bytes())?);
        out.push(0);
    }
    with_length(&out)
}

/// A session, and what came and was not read yet.
struct Session {
    line: Line,
    got: Vec<u8>,
}

impl Session {
    async fn open(host: &str, port: u16, judge: Judge<'_>) -> Result<Self> {
        let mut this = Self { line: Line::open(host, port, None, judge).await?, got: Vec::new() };
        // Version 0, nothing seen, for so long, no session yet, no password.
        let mut out = vec![0; 12];
        out.extend(SESSION_MS.to_be_bytes());
        out.extend([0; 8]);
        out.extend(with_length(&[0; 16])?);
        this.line.send(with_length(&out)?).await?;
        this.next().await?;
        Ok(this)
    }

    /// The next answer.
    async fn next(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(length) = self.got.first_chunk::<4>() {
                let length = usize::try_from(i32::from_be_bytes(*length)).ok().filter(|length| *length <= MOST);
                let end = length.ok_or_else(strange)? + 4;
                if let Some(answer) = self.got.get(4..end).map(<[u8]>::to_vec) {
                    drop(self.got.drain(..end));
                    return Ok(answer);
                }
            }
            if !self.line.receive(&mut self.got).await? {
                return Err(Error::new(Code::UNAVAILABLE, "ZooKeeper closed the connection"));
            }
        }
    }

    /// Asks the same of all `paths`, and answers what `read` makes of each
    /// answer; none for a node that is not there.
    async fn ask<T>(&mut self, kind: i32, paths: &[String], read: fn(&[u8]) -> Result<T>) -> Result<Vec<Option<T>>> {
        let mut out = Vec::new();
        for path in paths {
            out.extend(question(1, kind, path)?);
        }
        self.line.send(out).await?;
        let mut all = Vec::with_capacity(paths.len());
        for path in paths {
            let answer = self.next().await?;
            let mut rest = answer.as_slice();
            take(&mut rest, 12)?;
            all.push(match number(&mut rest)? {
                0 => Some(read(rest)?),
                NO_NODE => None,
                code => return Err(Error::new(Code::UNAVAILABLE, format!("ZooKeeper refused to read {path} (code {code})"))),
            });
        }
        Ok(all)
    }
}

fn names(mut answer: &[u8]) -> Result<Vec<String>> {
    let count = number(&mut answer)?.max(0);
    (0..count).map(|_| bytes(&mut answer).map(|name| String::from_utf8_lossy(name).into_owned())).collect()
}

fn content(mut answer: &[u8]) -> Result<Vec<u8>> {
    bytes(&mut answer).map(<[u8]>::to_vec)
}

/// What each child of `path` holds, for no more than `most` of them.
///
/// # Errors
/// What `judge` says of the server, why it cannot be read, or that there is
/// no such node.
pub async fn children((host, port): (&str, u16), path: &str, most: usize, judge: Judge<'_>) -> Result<Vec<Vec<u8>>> {
    let mut session = Session::open(host, port, judge).await?;
    let named = session.ask(GET_CHILDREN, &[path.to_owned()], names).await?.into_iter().flatten().next();
    let mut named = named.ok_or_else(|| Error::new(Code::NOT_FOUND, format!("ZooKeeper has no node {path}")))?;
    named.sort_unstable();
    named.truncate(most);
    let paths: Vec<String> = named.iter().map(|name| format!("{}/{name}", path.trim_end_matches('/'))).collect();
    let mut all = Vec::with_capacity(paths.len());
    for paths in paths.chunks(AT_ONCE) {
        // One may have gone since it was named.
        all.extend(session.ask(GET_DATA, paths, content).await?.into_iter().flatten());
    }
    // It would be kept for a while otherwise. Nobody waits for the answer.
    let _ = session.line.send(question(1, CLOSE, "")?).await;
    Ok(all)
}

#[cfg(test)]
pub mod tests {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::thread;

    use super::*;

    fn heard(stream: &mut TcpStream) -> Option<Vec<u8>> {
        let mut length = [0; 4];
        stream.read_exact(&mut length).ok()?;
        let mut all = vec![0; usize::try_from(i32::from_be_bytes(length)).ok()?];
        stream.read_exact(&mut all).ok().map(|()| all)
    }

    fn serve(stream: &mut TcpStream, parent: &str, children: &[(&str, Option<&str>)]) -> Option<()> {
        let hello = heard(stream)?;
        assert_eq!(hello.len(), 44);
        stream.write_all(&with_length(&[0; 36]).ok()?).ok()?;
        while let Some(asked) = heard(stream) {
            let mut asked = asked.as_slice();
            let (_, kind) = (number(&mut asked).ok()?, number(&mut asked).ok()?);
            if kind == CLOSE {
                return Some(());
            }
            let path = String::from_utf8_lossy(bytes(&mut asked).ok()?).into_owned();
            let child = || children.iter().find(|(name, _)| path == format!("{parent}/{name}")).and_then(|(_, held)| *held);
            let content = match kind {
                GET_CHILDREN if path == parent => {
                    let names = children.iter().map(|(name, _)| with_length(name.as_bytes())).collect::<Result<Vec<_>>>().ok()?;
                    Some([i32::try_from(children.len()).ok()?.to_be_bytes().to_vec(), names.concat()].concat())
                }
                GET_DATA => child().map(|held| [with_length(held.as_bytes()).unwrap_or_default(), vec![0; 68]].concat()),
                _ => None,
            };
            let code = if content.is_some() { 0 } else { NO_NODE };
            let answer = [vec![0; 12], code.to_be_bytes().to_vec(), content.unwrap_or_default()].concat();
            // It may come in pieces.
            for piece in with_length(&answer).ok()?.chunks(7) {
                stream.write_all(piece).ok()?;
            }
        }
        None
    }

    /// A server whose node `parent` has `children`, each with what it holds
    /// or gone when it is read.
    pub fn server(parent: &'static str, children: &'static [(&'static str, Option<&'static str>)]) -> Result<SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let at = listener.local_addr()?;
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let _ = serve(&mut stream, parent, children);
            }
        });
        Ok(at)
    }

    #[test]
    fn the_children_of_a_node_are_read() -> Result<()> {
        let at = server("/app", &[("b", Some("two")), ("gone", None), ("a", Some("one"))])?;
        let of = |path, most| {
            kinetio::block_on(async move { children((&at.ip().to_string(), at.port()), path, most, &|_| Ok(())).await })
        };
        assert_eq!(of("/app", 8)?, [b"one", b"two"]);
        assert_eq!(of("/app", 1)?, [b"one"]);
        assert!(of("/other", 8).is_err_and(|e| e.code == Code::NOT_FOUND));
        Ok(())
    }

    #[test]
    fn what_is_no_zookeeper_is_an_error_and_takes_no_memory() -> Result<()> {
        let too_much = &b"HTTP/1.1 400 Bad Request\r\n\r\n"[..];
        for (says, why) in [(too_much, "does not answer as"), (&[0, 0, 0, 9, 1], "closed the connection")] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let at = listener.local_addr()?;
            thread::spawn(move || {
                let Ok((mut stream, _)) = listener.accept() else { return };
                let _ = (stream.write_all(says), heard(&mut stream));
            });
            let done = kinetio::block_on(async move { children(("127.0.0.1", at.port()), "/app", 8, &|_| Ok(())).await });
            assert!(done.is_err_and(|e| e.code == Code::UNAVAILABLE && e.message.contains(why)), "{why}");
        }
        Ok(())
    }
}
