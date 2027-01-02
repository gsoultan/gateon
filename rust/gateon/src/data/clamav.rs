// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Files that `ClamAV` looks through.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use beerus::Result;
use kinetio::net::{TcpStream, UnixStream};
use kinetio::time::timeout;

use crate::domain::fail::invalid;

/// How long it may take to answer the call.
const CONNECT: Duration = Duration::from_secs(2);
/// How much of a file goes at once.
const PIECE: usize = 32 * 1024;
/// The longest answer: a name and a word.
const LONGEST: usize = 1024;

/// Where it listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scanner {
    /// A host and a port.
    Tcp(String),
    /// A socket in the file system.
    Unix(PathBuf),
}

/// Why nobody knows of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unknown {
    /// It is not there, or is no `ClamAV`.
    Gone(String),
    /// It could not look through this one.
    Refused(String),
}

enum Stream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Stream {
    async fn write(&self, piece: Vec<u8>) -> (io::Result<()>, Vec<u8>) {
        match self {
            Self::Tcp(stream) => stream.write_all(piece).await,
            Self::Unix(stream) => stream.write_all(piece).await,
        }
    }

    async fn read(&self) -> io::Result<Vec<u8>> {
        let (read, mut piece) = match self {
            Self::Tcp(stream) => stream.read(Vec::with_capacity(LONGEST)).await,
            Self::Unix(stream) => stream.read(Vec::with_capacity(LONGEST)).await,
        };
        piece.truncate(read?);
        Ok(piece)
    }
}

impl Scanner {
    /// Reads `tcp://host:port`, `unix:///path` or a path.
    ///
    /// # Errors
    /// When it is none.
    pub fn parse(text: &str) -> Result<Self> {
        let Some((scheme, rest)) = text.split_once("://").or_else(|| text.split_once(':')) else {
            return if text.starts_with('/') { Ok(Self::Unix(text.into())) } else { Err(no_address(text)) };
        };
        match scheme {
            "tcp" if rest.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok()) => {
                Ok(Self::Tcp(rest.to_owned()))
            }
            "unix" if rest.starts_with('/') => Ok(Self::Unix(rest.into())),
            _ => Err(no_address(text)),
        }
    }

    async fn connect(&self) -> io::Result<Stream> {
        match self {
            Self::Tcp(at) => TcpStream::connect(at.as_str()).await.map(Stream::Tcp),
            Self::Unix(at) => UnixStream::connect(at).await.map(Stream::Unix),
        }
    }

    /// Has a file looked through. What comes back is the name of the malware
    /// it is, if it is any.
    ///
    /// # Errors
    /// Why nobody knows: that is not the same as a clean file.
    pub async fn scan(&self, file: &[u8], patience: Duration) -> std::result::Result<Option<String>, Unknown> {
        let gone = |e: io::Error| Unknown::Gone(e.to_string());
        let connected = timeout(CONNECT.min(patience), self.connect()).await;
        let stream = connected.map_err(|_| Unknown::Gone("it does not answer".into()))?.map_err(gone)?;
        let asked = timeout(patience, ask(&stream, file)).await;
        // How long that takes is the file's doing as much as the scanner's.
        asked.map_err(|_| Unknown::Refused("it takes too long".into()))?
    }
}

fn no_address(text: &str) -> beerus::Error {
    invalid(format!("the scanner {text:?} is no address such as tcp://localhost:3310 or unix:///run/clamd.sock"))
}

async fn ask(stream: &Stream, file: &[u8]) -> std::result::Result<Option<String>, Unknown> {
    let sent = send(stream, file).await;
    // One that refuses a file half-way says why and hangs up.
    let mut line = Vec::new();
    while !line.contains(&b'\n') && line.len() < LONGEST {
        match stream.read().await {
            Ok(piece) if piece.is_empty() => break,
            Ok(mut piece) => line.append(&mut piece),
            Err(e) => return Err(Unknown::Gone(sent.err().unwrap_or(e).to_string())),
        }
    }
    let Some(line) = line.iter().position(|b| *b == b'\n').and_then(|end| line.get(..end)) else {
        // An answer that is cut short is none.
        return Err(Unknown::Gone(sent.err().map_or_else(|| "it hung up without an answer".into(), |e| e.to_string())));
    };
    verdict(String::from_utf8_lossy(line).trim_end_matches('\r'))
}

async fn send(stream: &Stream, file: &[u8]) -> io::Result<()> {
    let mut piece = b"nINSTREAM\n".to_vec();
    for part in file.chunks(PIECE) {
        piece.extend_from_slice(&u32::try_from(part.len()).unwrap_or_default().to_be_bytes());
        piece.extend_from_slice(part);
        let (sent, back) = stream.write(piece).await;
        sent?;
        piece = back;
        piece.clear();
    }
    piece.extend_from_slice(&[0; 4]);
    stream.write(piece).await.0
}

/// Only what `ClamAV` says of a clean file is taken for that.
fn verdict(line: &str) -> std::result::Result<Option<String>, Unknown> {
    let quoted = || line.chars().filter(|c| !c.is_control()).take(120).collect::<String>();
    match line.strip_prefix("stream: ") {
        Some("OK") => Ok(None),
        Some(rest) if rest.ends_with(" FOUND") => {
            Ok(Some(rest.trim_end_matches(" FOUND").chars().filter(|c| !c.is_control()).collect()))
        }
        _ if line.ends_with(" ERROR") => Err(Unknown::Refused(quoted())),
        _ => Err(Unknown::Gone(format!("it answers {:?}, which ClamAV does not", quoted()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clean_file_is_one() {
        assert_eq!(verdict("stream: OK"), Ok(None));
        assert_eq!(verdict("stream: Win.Test.EICAR_HDB-1 FOUND"), Ok(Some("Win.Test.EICAR_HDB-1".into())));
        assert!(matches!(verdict("INSTREAM size limit exceeded. ERROR"), Err(Unknown::Refused(_))));
        for other in ["", "OK", "HTTP/1.1 400 Bad Request", "stream: OK really", "PONG"] {
            assert!(matches!(verdict(other), Err(Unknown::Gone(_))), "{other}");
        }
    }

    #[test]
    fn an_address_is_one_of_these() {
        assert_eq!(Scanner::parse("tcp://localhost:3310").ok(), Some(Scanner::Tcp("localhost:3310".into())));
        for unix in ["unix:///run/c", "unix:/run/c", "/run/c"] {
            assert_eq!(Scanner::parse(unix).ok(), Some(Scanner::Unix("/run/c".into())), "{unix}");
        }
        for bad in ["", "localhost", "localhost:3310", "tcp://host", "tcp://:1", "http://a:1"] {
            assert!(Scanner::parse(bad).is_err(), "{bad}");
        }
    }
}
