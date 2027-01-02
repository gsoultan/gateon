// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A small HTTP/1.1 client that sends exactly the bytes it is told to.
//!
//! It is deliberately not built on kinetio-http. The Rust Gateon will be, and
//! a shared bug on both ends of a connection would look like agreement.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;

use crate::Result;

/// The most a response may hold. A gateway that answers more is at fault.
const MAX_RESPONSE: usize = 32 << 20;
const TIMEOUT: Duration = Duration::from_secs(30);

/// A browser's User-Agent, because a bare client is itself a signal the
/// gateway judges.
pub const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

/// Where a request goes, and whether TLS is spoken there.
#[derive(Clone)]
pub struct Target {
    /// The listener.
    pub addr: SocketAddr,
    /// TLS settings, when the listener speaks it.
    pub tls: Option<Arc<rustls::ClientConfig>>,
}

impl Target {
    /// A plaintext listener on loopback.
    pub fn plain(port: u16) -> Self {
        Self { addr: SocketAddr::from(([127, 0, 0, 1], port)), tls: None }
    }
}

/// One request, written in the order given.
#[derive(Clone, Debug)]
pub struct Request {
    /// The method, sent as is.
    pub method: String,
    /// The request target, sent as is: no escaping, no normalization.
    pub target: String,
    /// Headers in order. Host and Content-Length are added when absent.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Request {
    /// A request with a browser's User-Agent and no body.
    pub fn new(method: &str, target: &str) -> Self {
        Self {
            method: method.to_owned(),
            target: target.to_owned(),
            headers: vec![("User-Agent".to_owned(), BROWSER.to_owned())],
            body: Vec::new(),
        }
    }

    /// Adds a header, or replaces one of the same name.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Sets the body.
    #[must_use]
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Sets a JSON body and its Content-Type.
    #[must_use]
    pub fn json(self, value: &serde_json::Value) -> Self {
        self.header("Content-Type", "application/json").body(value.to_string())
    }

    fn has(&self, name: &str) -> bool {
        self.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
    }

    /// The bytes that go on the wire.
    pub fn bytes(&self, host: &str) -> Vec<u8> {
        let mut head = format!("{} {} HTTP/1.1\r\n", self.method, self.target);
        if !self.has("Host") {
            head.push_str(&format!("Host: {host}\r\n"));
        }
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        let framed = self.has("Content-Length") || self.has("Transfer-Encoding");
        if !framed && (!self.body.is_empty() || matches!(self.method.as_str(), "POST" | "PUT" | "PATCH")) {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }

    /// Sends the request on a connection of its own and reads the answer.
    pub fn send(&self, target: &Target) -> Result<Response> {
        let wire = self.bytes(&target.addr.to_string());
        let mut stream = connect(target)?;
        // A gateway may refuse before it has read the whole body and close, so
        // a failed write is not the answer: what it sent back is.
        let wrote = stream.write_all(&wire).and_then(|()| stream.flush());
        read_response(&mut stream, self.method == "HEAD").map_err(|e| match wrote {
            Err(w) => format!("{} {}: write: {w}; read: {e}", self.method, self.target).into(),
            Ok(()) => format!("{} {}: {e}", self.method, self.target).into(),
        })
    }
}

/// An answer.
#[derive(Clone, Debug)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// Headers in the order they arrived.
    pub headers: Vec<(String, String)>,
    /// The body, with any transfer coding removed.
    pub body: Vec<u8>,
}

impl Response {
    /// The first header of this name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body as JSON.
    pub fn json(&self) -> Result<serde_json::Value> {
        serde_json::from_slice(&self.body)
            .map_err(|e| format!("status {}: body is not JSON ({e}): {}", self.status, self.text()).into())
    }
}

/// A connection, plaintext or TLS.
pub trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// Opens a connection to the target.
pub fn connect(target: &Target) -> Result<Box<dyn Stream>> {
    connect_within(target, TIMEOUT)
}

/// Opens a connection that gives up on a silent peer after `patience`.
pub fn connect_within(target: &Target, patience: Duration) -> Result<Box<dyn Stream>> {
    let tcp = TcpStream::connect_timeout(&target.addr, TIMEOUT)?;
    tcp.set_read_timeout(Some(patience))?;
    tcp.set_write_timeout(Some(TIMEOUT))?;
    tcp.set_nodelay(true)?;
    match &target.tls {
        None => Ok(Box::new(tcp)),
        Some(config) => {
            let name = ServerName::try_from("localhost")?;
            let session = rustls::ClientConnection::new(Arc::clone(config), name)?;
            Ok(Box::new(rustls::StreamOwned::new(session, tcp)))
        }
    }
}

/// Reads one response head and the body its framing announces.
pub fn read_response(stream: &mut dyn Read, head_only: bool) -> Result<Response> {
    let mut reader = Reader { stream, buf: Vec::new(), at: 0 };
    loop {
        let line = reader.line()?;
        let status: u16 =
            line.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| format!("not a status line: {line:?}"))?;
        let mut headers = Vec::new();
        loop {
            let line = reader.line()?;
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').ok_or_else(|| format!("not a header: {line:?}"))?;
            headers.push((name.to_owned(), value.trim().to_owned()));
        }
        if status == 101 || status >= 200 {
            let mut response = Response { status, headers, body: Vec::new() };
            if !head_only && status != 101 && status != 204 && status != 304 {
                response.body = reader.body(&response)?;
            }
            return Ok(response);
        }
        // An interim answer: the real one follows.
    }
}

struct Reader<'a> {
    stream: &'a mut dyn Read,
    buf: Vec<u8>,
    at: usize,
}

impl Reader<'_> {
    fn fill(&mut self) -> Result<bool> {
        let mut chunk = [0u8; 16 << 10];
        let n = match self.stream.read(&mut chunk) {
            Ok(n) => n,
            // rustls reports a peer that closed without close_notify this way.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e.into()),
        };
        self.buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if self.buf.len() > MAX_RESPONSE {
            return Err("the response is larger than the suite accepts".into());
        }
        Ok(n > 0)
    }

    fn rest(&self) -> &[u8] {
        self.buf.get(self.at..).unwrap_or_default()
    }

    fn line(&mut self) -> Result<String> {
        loop {
            if let Some(i) = self.rest().windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(self.rest().get(..i).unwrap_or_default()).into_owned();
                self.at += i + 2;
                return Ok(line);
            }
            if !self.fill()? {
                return Err("the connection closed before an answer was complete".into());
            }
        }
    }

    fn take(&mut self, n: usize) -> Result<Vec<u8>> {
        while self.rest().len() < n {
            if !self.fill()? {
                return Err(format!("the body ended {} bytes early", n - self.rest().len()).into());
            }
        }
        let out = self.rest().get(..n).unwrap_or_default().to_vec();
        self.at += n;
        Ok(out)
    }

    fn body(&mut self, response: &Response) -> Result<Vec<u8>> {
        if response.header("Transfer-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            let mut out = Vec::new();
            loop {
                let line = self.line()?;
                let size = usize::from_str_radix(line.split(';').next().unwrap_or_default().trim(), 16)?;
                if size == 0 {
                    while !self.line()?.is_empty() {}
                    return Ok(out);
                }
                if size > MAX_RESPONSE {
                    return Err("a chunk is larger than the suite accepts".into());
                }
                out.extend(self.take(size)?);
                self.take(2)?;
            }
        }
        if let Some(length) = response.header("Content-Length") {
            return self.take(length.parse()?);
        }
        while self.fill()? {}
        Ok(self.rest().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(wire: &str) -> Response {
        read_response(&mut wire.as_bytes(), false).unwrap_or_else(|e| Response {
            status: 0,
            headers: Vec::new(),
            body: e.to_string().into_bytes(),
        })
    }

    #[test]
    fn chunked_bodies_are_joined() {
        let r = read("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n5;x=y\r\npedia\r\n0\r\n\r\n");
        assert_eq!((r.status, r.text().as_str()), (200, "wikipedia"));
    }

    #[test]
    fn an_interim_answer_is_skipped() {
        let r = read("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno");
        assert_eq!((r.status, r.text().as_str()), (403, "no"));
    }

    #[test]
    fn a_short_body_is_an_error_not_a_body() {
        assert_eq!(read("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").status, 0);
    }

    #[test]
    fn the_target_is_sent_as_written() {
        let wire = Request::new("GET", "/a/../b?x=%zz").bytes("h");
        assert!(wire.starts_with(b"GET /a/../b?x=%zz HTTP/1.1\r\nHost: h\r\n"));
    }
}
