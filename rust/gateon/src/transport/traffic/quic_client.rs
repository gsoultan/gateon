// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A client that speaks HTTP/3, for the tests: one connection, and one
//! request after the other. Its transport is not the gateway's own, so that
//! the two cannot be wrong in the same way.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use beerus::{Error, Result};
use kinetio::net::UdpSocket;
use kinetio::time::timeout;
use kinetio_http_h3::qpack;
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, Event, StreamId};

use crate::domain::fail::invalid;

/// How long anything may take.
const PATIENCE: Duration = Duration::from_secs(5);

/// A connection.
pub(super) struct Quic {
    socket: UdpSocket,
    at: SocketAddr,
    endpoint: Endpoint,
    handle: ConnectionHandle,
    connection: quinn_proto::Connection,
    is_agreed: bool,
}

impl Quic {
    /// Connects, and agrees on TLS as `terms` say, for `host`.
    pub(super) async fn connect(at: SocketAddr, mut terms: rustls::ClientConfig, host: &str) -> Result<Self> {
        terms.alpn_protocols = vec![b"h3".to_vec()];
        let config = quinn_proto::ClientConfig::new(Arc::new(QuicClientConfig::try_from(terms).map_err(Error::internal)?));
        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
        let (handle, connection) = endpoint.connect(Instant::now(), config, at, host).map_err(Error::internal)?;
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let mut client = Self { socket, at, endpoint, handle, connection, is_agreed: false };
        while !client.is_agreed {
            client.turn().await?;
        }
        // The stream that says how this end speaks: as everybody does.
        let control = client.connection.streams().open(Dir::Uni).ok_or_else(|| invalid("no stream may be opened"))?;
        client.connection.send_stream(control).write(&[0x00, 0x04, 0x00]).map_err(Error::internal)?;
        Ok(client)
    }

    /// Sends what there is to send and takes what comes.
    async fn turn(&mut self) -> Result<()> {
        while let Some(event) = self.connection.poll() {
            match event {
                Event::Connected => self.is_agreed = true,
                Event::ConnectionLost { reason } => return Err(Error::internal(reason)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        while self.connection.poll_transmit(Instant::now(), 1, &mut out).is_some() {
            self.socket.send_to(std::mem::take(&mut out), self.at).await.0?;
        }
        let due = self.connection.poll_timeout().map_or(PATIENCE, |at| at.saturating_duration_since(Instant::now()));
        let Ok((got, piece)) = timeout(due.min(PATIENCE), self.socket.recv_from(Vec::with_capacity(2048))).await else {
            self.connection.handle_timeout(Instant::now());
            return if due < PATIENCE { Ok(()) } else { Err(invalid("nothing came")) };
        };
        let (_, from) = got?;
        let event = self.endpoint.handle(Instant::now(), from, None, None, piece.as_slice().into(), &mut out);
        if let Some(DatagramEvent::ConnectionEvent(_, event)) = event {
            self.connection.handle_event(event);
        }
        while let Some(event) = self.connection.poll_endpoint_events() {
            self.endpoint.handle_event(self.handle, event).into_iter().for_each(|event| self.connection.handle_event(event));
        }
        Ok(())
    }

    /// Asks for `/r/a` of a host, and answers the head of what it says, as
    /// lines in small letters.
    pub(super) async fn get(&mut self, host: &str) -> Result<String> {
        let mut head = Vec::new();
        qpack::begin(&mut head);
        for (name, value) in [(":method", "GET"), (":scheme", "https"), (":authority", host), (":path", "/r/a")] {
            qpack::field(&mut head, name.as_bytes(), value.as_bytes(), false);
        }
        let length = u8::try_from(head.len()).ok().filter(|length| *length < 64).ok_or_else(|| invalid("too long"))?;
        let frame = [&[0x01, length], head.as_slice()].concat();
        let stream = self.connection.streams().open(Dir::Bi).ok_or_else(|| invalid("no stream may be opened"))?;
        self.connection.send_stream(stream).write(&frame).map_err(Error::internal)?;
        self.connection.send_stream(stream).finish().map_err(Error::internal)?;
        let mut all = Vec::new();
        while !self.read(stream, &mut all)? {
            self.turn().await?;
        }
        first_head(&all).ok_or_else(|| invalid("there is no head"))
    }

    /// Takes what has come on a stream, and says whether that was all.
    fn read(&mut self, stream: StreamId, all: &mut Vec<u8>) -> Result<bool> {
        let mut received = self.connection.recv_stream(stream);
        let mut pieces = received.read(true).map_err(Error::internal)?;
        let is_over = loop {
            match pieces.next(usize::MAX) {
                Ok(Some(piece)) => all.extend_from_slice(&piece.bytes),
                Ok(None) => break true,
                Err(quinn_proto::ReadError::Blocked) => break false,
                Err(e) => return Err(Error::internal(e)),
            }
        };
        let _ = pieces.finalize();
        Ok(is_over)
    }
}

/// A number as QUIC writes it, and what is after it.
fn number(from: &[u8]) -> Option<(usize, &[u8])> {
    let (first, _) = from.split_first()?;
    let (all, rest) = from.split_at_checked(1 << (first >> 6))?;
    let start = usize::from(first & 0x3f);
    Some((all.iter().skip(1).fold(start, |sum, byte| (sum << 8) | usize::from(*byte)), rest))
}

fn first_head(all: &[u8]) -> Option<String> {
    let (kind, rest) = number(all)?;
    let (length, rest) = number(rest)?;
    let (mut lines, mut scratch) = (String::new(), Vec::new());
    let line = |name: &[u8], value: &[u8]| {
        lines += &format!("{}: {}\r\n", String::from_utf8_lossy(name), String::from_utf8_lossy(value)).to_ascii_lowercase();
    };
    qpack::decode(rest.get(..length).filter(|_| kind == 1)?, &mut scratch, line).ok()?;
    Some(lines)
}
