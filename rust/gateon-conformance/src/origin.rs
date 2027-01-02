// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The backend the gateway proxies to: it answers with what it was sent.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};

use crate::Result;

/// A request as the backend received it.
#[derive(Clone, Debug)]
pub struct Seen {
    /// The request line.
    pub line: String,
    /// Headers in the order they arrived.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// An HTTP backend on loopback, for the life of the process.
///
/// It echoes the request as JSON. A few paths, matched anywhere in the target,
/// ask for something else: `status-NNN`, `slow`, `big`, `set-cookie`,
/// `websocket`, `/eureka`, a registry that names this backend, and `/events`,
/// two events a second apart.
#[derive(Clone)]
pub struct Origin {
    /// The port it listens on.
    pub port: u16,
    name: &'static str,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Origin {
    /// Starts a backend that calls itself `name`.
    pub fn start(name: &'static str) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let origin = Self { port: listener.local_addr()?.port(), name, seen: Arc::default() };
        let accepting = origin.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let origin = accepting.clone();
                std::thread::spawn(move || {
                    let _ = origin.serve(stream);
                });
            }
        });
        Ok(origin)
    }

    /// Takes what has arrived since the last call.
    pub fn drain(&self) -> Vec<Seen> {
        std::mem::take(&mut *self.seen.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn serve(&self, mut stream: TcpStream) -> Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        let mut buf = Vec::new();
        while let Some(seen) = read_request(&mut stream, &mut buf)? {
            // Health checks are the gateway's own and would mix with the
            // requests a test is counting.
            let probe = seen.line.starts_with("GET /healthz ") || seen.line.starts_with("HEAD / ");
            if !probe {
                self.seen.lock().unwrap_or_else(PoisonError::into_inner).push(seen.clone());
            }
            if seen.line.contains("websocket") && header(&seen, "Upgrade").is_some() {
                return echo_websocket(&mut stream, &seen, &mut buf);
            }
            if seen.line.contains("/events") {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n")?;
                std::thread::sleep(Duration::from_secs(1));
                stream.write_all(b"9\r\ndata: 2\n\n\r\n0\r\n\r\n")?;
                continue;
            }
            stream.write_all(&self.answer(&seen))?;
        }
        Ok(())
    }

    fn answer(&self, seen: &Seen) -> Vec<u8> {
        let mut status = 200;
        let mut extra = String::new();
        if let Some(rest) = seen.line.split("status-").nth(1) {
            status = rest.chars().take(3).collect::<String>().parse().unwrap_or(200);
        }
        if seen.line.contains("slow") {
            std::thread::sleep(Duration::from_secs(1));
        }
        if seen.line.contains("set-cookie") {
            extra.push_str("Set-Cookie: app=1; Path=/\r\nServer: origin/1.0\r\nX-Powered-By: origin\r\n");
        }
        let mut body = if seen.line.contains("big") {
            json!({"origin": self.name, "filler": "lorem ipsum ".repeat(2000)})
        } else if seen.line.contains("/eureka") {
            json!({"application": {"instance": [{"ipAddr": "127.0.0.1", "status": "UP", "port": {"$": self.port}}]}})
        } else {
            self.echo(seen)
        }
        .to_string();
        let mut framing = format!("Content-Length: {}\r\n", body.len());
        if matches!(status, 204 | 304) {
            framing.clear();
            body.clear();
        } else if seen.line.starts_with("HEAD ") {
            body.clear();
        }
        format!(
            "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nX-Origin: {}\r\n{extra}{framing}\r\n{body}",
            self.name
        )
        .into_bytes()
    }

    fn echo(&self, seen: &Seen) -> Value {
        let headers: Vec<Value> = seen.headers.iter().map(|(n, v)| json!([n, v])).collect();
        json!({"origin": self.name, "line": seen.line, "headers": headers, "body": String::from_utf8_lossy(&seen.body)})
    }
}

/// A header of a received request.
pub fn header<'a>(seen: &'a Seen, name: &str) -> Option<&'a str> {
    seen.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

/// The value RFC 6455 derives from a client's key.
pub fn websocket_accept(key: &str) -> String {
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    );
    crate::encoding::base64(digest.as_ref())
}

/// Accepts the upgrade and sends every byte after it straight back, unmasked
/// frames included: the test on the other side compares bytes.
fn echo_websocket(stream: &mut TcpStream, seen: &Seen, early: &mut Vec<u8>) -> Result<()> {
    let accept = websocket_accept(header(seen, "Sec-WebSocket-Key").unwrap_or_default());
    stream.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes())?;
    let mut pending = std::mem::take(early);
    let mut chunk = [0u8; 4096];
    loop {
        // Short client frames only: two header bytes, four of mask, the text.
        while let (Some(&first), Some(&second)) = (pending.first(), pending.get(1)) {
            let length = usize::from(second & 0x7f);
            let Some(frame) = pending.get(..6 + length) else {
                break;
            };
            let mask: Vec<u8> = frame.iter().skip(2).take(4).copied().collect();
            let payload: Vec<u8> = frame.iter().skip(6).zip(mask.iter().cycle()).map(|(b, m)| b ^ m).collect();
            let mut reply = vec![first, second & 0x7f];
            reply.extend(payload);
            stream.write_all(&reply)?;
            pending.drain(..6 + length);
            if first & 0x0f == 8 {
                return Ok(());
            }
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        pending.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
}

fn read_request(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<Option<Seen>> {
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if !fill(stream, buf)? {
            return Ok(None);
        }
    };
    let head = String::from_utf8_lossy(buf.get(..end).unwrap_or_default()).into_owned();
    buf.drain(..end + 4);
    let mut lines = head.split("\r\n");
    let line = lines.next().unwrap_or_default().to_owned();
    let headers: Vec<(String, String)> =
        lines.filter_map(|l| l.split_once(':')).map(|(n, v)| (n.to_owned(), v.trim().to_owned())).collect();
    let mut seen = Seen { line, headers, body: Vec::new() };
    if header(&seen, "Transfer-Encoding").is_some() {
        // A body cut short is no request: the sender gave up on it.
        let Some(body) = read_chunked(stream, buf)? else {
            return Ok(None);
        };
        seen.body = body;
    } else if let Some(length) = header(&seen, "Content-Length").and_then(|v| v.parse::<usize>().ok()) {
        while buf.len() < length && fill(stream, buf)? {}
        if buf.len() < length {
            return Ok(None);
        }
        seen.body = buf.drain(..length).collect();
    }
    Ok(Some(seen))
}

fn read_chunked(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let end = loop {
            if let Some(i) = buf.windows(2).position(|w| w == b"\r\n") {
                break i;
            }
            if !fill(stream, buf)? {
                return Ok(None);
            }
        };
        let size = usize::from_str_radix(
            String::from_utf8_lossy(buf.get(..end).unwrap_or_default()).split(';').next().unwrap_or_default().trim(),
            16,
        )?;
        while buf.len() < end + 4 + size && fill(stream, buf)? {}
        if buf.len() < end + 4 + size {
            return Ok(None);
        }
        out.extend(buf.iter().skip(end + 2).take(size));
        buf.drain(..end + 4 + size);
        if size == 0 {
            return Ok(Some(out));
        }
    }
}

fn fill(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<bool> {
    let mut chunk = [0u8; 16 << 10];
    let n = stream.read(&mut chunk)?;
    buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    Ok(n > 0)
}

/// A TCP backend that sends back what it receives, for layer-4 routes.
pub fn start_tcp_echo() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = stream.read(&mut chunk) {
                    if n == 0 || stream.write_all(chunk.get(..n).unwrap_or_default()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    Ok(port)
}

/// A UDP backend that sends back what it receives.
pub fn start_udp_echo() -> Result<u16> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let port = socket.local_addr()?.port();
    std::thread::spawn(move || {
        let mut datagram = [0u8; 2048];
        while let Ok((n, from)) = socket.recv_from(&mut datagram) {
            let _ = socket.send_to(datagram.get(..n).unwrap_or_default(), from);
        }
    });
    Ok(port)
}
