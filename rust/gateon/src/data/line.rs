// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A connection to a server that somebody named.
//!
//! An HTTP client looks a name up by itself, and by then the name can lead
//! elsewhere than when it was checked. Here the address that was judged is
//! the address that is connected to.

use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use beerus::{Code, Error, Result};
use kinetio::net::TcpStream;
use kinetio_http::codec::h1::{ChunkDecoder, ResponseFraming, ResponseHead, Url, encode_request_head, parse_response_head};
use kinetio_http::codec::h2::{ClientConfig as Limits, ClientConnection, ClientEvent, RequestHead};
use kinetio_http::tls::ClientConfig;
use kinetio_http::{HeaderList, Method};
use kinetio_http_tls::Connection;

use crate::domain::fail::invalid;

const MOST_HEAD: usize = 64 * 1024;
const MOST_MESSAGE: usize = 1024 * 1024;
/// What is asked of the system at once.
const PIECE: usize = 16 * 1024;

fn failed(why: impl std::fmt::Display) -> Error {
    Error::new(Code::UNAVAILABLE, why.to_string())
}

/// Says why an address may not be connected to, if it may not.
pub type Judge<'a> = &'a dyn Fn(SocketAddr) -> Result<()>;

/// A connection, with TLS or without.
#[derive(Debug)]
pub struct Line {
    tcp: TcpStream,
    tls: Option<Connection>,
}

/// The addresses of a host, each with this port.
///
/// # Errors
/// [`Code::UNAVAILABLE`] when it has none.
pub async fn addresses(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let of = (host.to_owned(), port);
    let found = kinetio::spawn_blocking(move || of.to_socket_addrs().map(Iterator::collect::<Vec<_>>)).await;
    let found = found.map_err(|_| failed(format!("the name {host} could not be resolved")))?;
    if found.is_empty() { Err(failed(format!("the name {host} has no address"))) } else { Ok(found) }
}

impl Line {
    /// Connects to `host`. With `tls`, its certificate has to be for `name`.
    ///
    /// # Errors
    /// What `judge` says of any address the host has, or why there is no
    /// connection.
    pub async fn open(host: &str, port: u16, tls: Option<(&ClientConfig, &str)>, judge: Judge<'_>) -> Result<Self> {
        let all = addresses(host, port).await?;
        // A name that leads to both would be tried until it is the other.
        all.iter().try_for_each(|at| judge(*at))?;
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        for at in all {
            match TcpStream::connect(at).await {
                Ok(tcp) => return Self::secured(tcp, tls).await,
                Err(e) => last = e,
            }
        }
        Err(failed(format!("no connection to {host}:{port}: {last}")))
    }

    async fn secured(tcp: TcpStream, tls: Option<(&ClientConfig, &str)>) -> Result<Self> {
        let Some((config, name)) = tls else { return Ok(Self { tcp, tls: None }) };
        let tls = Connection::client(config, name).map_err(|e| invalid(format!("TLS cannot be spoken to {name}: {e}")))?;
        let mut line = Self { tcp, tls: Some(tls) };
        while line.tls.as_ref().is_some_and(Connection::is_handshaking) {
            line.flush().await?;
            if !line.receive(&mut Vec::new()).await? {
                return Err(failed("the server closed the connection during the TLS handshake"));
            }
        }
        line.flush().await?;
        Ok(line)
    }

    /// Sends what TLS has to send.
    async fn flush(&mut self) -> Result<()> {
        let out = self.tls.as_mut().map(|tls| std::mem::take(tls.outgoing())).unwrap_or_default();
        if out.is_empty() { Ok(()) } else { self.tcp.write_all(out).await.0.map_err(failed) }
    }

    /// Sends this.
    ///
    /// # Errors
    /// When the connection is over.
    pub async fn send(&mut self, data: Vec<u8>) -> Result<()> {
        let Some(tls) = &mut self.tls else { return self.tcp.write_all(data).await.0.map_err(failed) };
        if !tls.write(&data) {
            return Err(failed("the TLS connection is closed"));
        }
        self.flush().await
    }

    /// Adds what comes next to `to`. False once nothing more will.
    ///
    /// # Errors
    /// When the connection breaks, or what comes is no TLS.
    pub async fn receive(&mut self, to: &mut Vec<u8>) -> Result<bool> {
        // What came with the goodbye was added the last time.
        if self.tls.as_ref().is_some_and(Connection::peer_closed) {
            return Ok(false);
        }
        let (read, piece) = self.tcp.read(Vec::with_capacity(PIECE)).await;
        if read.map_err(failed)? == 0 {
            return Ok(false);
        }
        let Some(tls) = &mut self.tls else {
            to.extend_from_slice(&piece);
            return Ok(true);
        };
        let taken = tls.read_tls(&piece).map_err(|e| failed(format!("TLS failed: {e}")));
        to.append(tls.plaintext());
        // An alert says why, also when it failed.
        let sent = self.flush().await;
        taken.and(sent).map(|()| true)
    }
}

/// What a server answered.
#[derive(Debug)]
pub struct Reply {
    /// The status.
    pub status: u16,
    /// The headers, in their order.
    pub headers: Vec<(String, String)>,
    /// The body, or its beginning.
    pub body: Vec<u8>,
}

impl Reply {
    /// A header's first value.
    pub fn header(&self, name: &str) -> &str {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map_or("", |(_, value)| value)
    }
}

/// Asks the server at `url` for what it names, and reads at most `most` of
/// the body. A redirect is an answer like any other.
///
/// # Errors
/// As [`Line::open`], and when the server does not speak HTTP/1.1.
pub async fn ask(method: Method, url: &Url<'_>, tls: &ClientConfig, name: &str, judge: Judge<'_>, most: usize) -> Result<Reply> {
    let mut line = Line::open(url.host, url.port, url.secure.then_some((tls, name)), judge).await?;
    let mut headers = HeaderList::new();
    for (name, value) in [("user-agent", "Gateon"), ("accept", "*/*"), ("connection", "close")] {
        let _ = headers.insert(name, value);
    }
    let mut out = Vec::new();
    encode_request_head(&mut out, method, url.target, &url.authority(), &headers, 0);
    line.send(out).await?;
    let mut wire = Vec::new();
    let (head, headers) = line.head(&mut wire, method == Method::Head).await?;
    let body = line.body(wire, head.framing, most).await?;
    Ok(Reply { status: head.status.as_u16(), headers, body })
}

fn no_http<E>(_: E) -> Error {
    failed("the server does not answer in HTTP/1.1")
}

impl Line {
    async fn head(&mut self, wire: &mut Vec<u8>, is_head: bool) -> Result<(ResponseHead, Vec<(String, String)>)> {
        loop {
            let mut headers = Vec::new();
            let add = |name: &str, value: &str| headers.push((name.to_owned(), value.to_owned()));
            match parse_response_head(wire, MOST_HEAD, is_head, add).map_err(no_http)? {
                Some(head) => {
                    drop(wire.drain(..head.head_len.min(wire.len())));
                    // Anything below it announces the answer that follows.
                    if head.status.as_u16() >= 200 {
                        return Ok((head, headers));
                    }
                }
                None if self.receive(wire).await? => {}
                None => return Err(failed("the server closed the connection before it answered")),
            }
        }
    }

    async fn body(&mut self, mut wire: Vec<u8>, framing: ResponseFraming, most: usize) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        let mut chunks = ChunkDecoder::new();
        let most = match framing {
            ResponseFraming::None => return Ok(body),
            ResponseFraming::Length(length) => length.min(most),
            _ => most,
        };
        loop {
            let room = most.saturating_sub(body.len());
            if framing == ResponseFraming::Chunked {
                let used = chunks.decode(&wire, &mut body, room).map_err(no_http)?;
                drop(wire.drain(..used.min(wire.len())));
            } else {
                body.extend(wire.drain(..).take(room));
            }
            if body.len() >= most || chunks.is_done() {
                return Ok(body);
            }
            if !self.receive(&mut wire).await? {
                let is_whole = framing == ResponseFraming::UntilClose;
                return if is_whole { Ok(body) } else { Err(failed("the server closed the connection within its answer")) };
            }
        }
    }

    /// Sends one gRPC message to `path` and answers the first that comes
    /// back. `Err` has the status in it when that is what came.
    ///
    /// # Errors
    /// When the server does not speak gRPC.
    pub async fn call(&mut self, authority: &str, path: &str, message: &[u8]) -> Result<Result<Vec<u8>, u32>> {
        let mut h2 = ClientConnection::new(Limits::default());
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        let head = RequestHead { method: "POST", scheme, authority, path };
        let headers = [("content-type", "application/grpc"), ("te", "trailers"), ("user-agent", "Gateon")];
        let id = h2.open(&head, headers, false).map_err(|_| failed("the server takes no request"))?;
        let mut framed = vec![0];
        framed.extend_from_slice(&u32::try_from(message.len()).unwrap_or(u32::MAX).to_be_bytes());
        framed.extend_from_slice(message);
        h2.send_data(id, &mut framed);
        h2.finish(id);
        let (mut out, mut wire, mut body) = (Vec::new(), Vec::new(), Vec::new());
        loop {
            while let Some(event) = h2.poll_event() {
                if let Some(done) = heard(&mut h2, id, event, &mut body)? {
                    return Ok(done);
                }
            }
            h2.transmit(&mut out);
            if !out.is_empty() {
                self.send(std::mem::take(&mut out)).await?;
            }
            if !self.receive(&mut wire).await? {
                return Err(failed("the server closed the connection before it answered in HTTP/2"));
            }
            let used = h2.receive(&wire);
            drop(wire.drain(..used.min(wire.len())));
        }
    }
}

/// The status in trailers, or in a head that is all there is.
fn status(of: &HeaderList) -> Option<u32> {
    of.get("grpc-status").and_then(|status| status.parse().ok())
}

/// What one event of a call means, once it says how the call went.
fn heard(h2: &mut ClientConnection, id: u32, event: ClientEvent, body: &mut Vec<u8>) -> Result<Option<Result<Vec<u8>, u32>>> {
    let no_grpc = || failed("the server does not answer in gRPC");
    match event {
        ClientEvent::Head(_, code, headers) => {
            let is_grpc = headers.get("content-type").is_some_and(|kind| kind.starts_with("application/grpc"));
            if code.as_u16() != 200 || !is_grpc {
                return Err(no_grpc());
            }
            Ok(status(&headers).filter(|status| *status != 0).map(Err))
        }
        ClientEvent::Data(_) => {
            let mut piece = Vec::new();
            h2.read(id, &mut piece);
            h2.release(id, piece.len());
            body.append(&mut piece);
            let Some(([compressed, length @ ..], rest)) = body.split_first_chunk::<5>() else { return Ok(None) };
            let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
            if *compressed != 0 || length > MOST_MESSAGE {
                return Err(no_grpc());
            }
            Ok(rest.get(..length).map(|message| Ok(message.to_vec())))
        }
        ClientEvent::Trailers(_, trailers) => Ok(status(&trailers).filter(|status| *status != 0).map(Err)),
        ClientEvent::End(_) | ClientEvent::Reset(..) => Err(no_grpc()),
    }
}
