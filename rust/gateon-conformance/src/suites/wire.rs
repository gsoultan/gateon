// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Requests no client library would send, byte for byte. Where a proxy and
//! the server behind it frame a request differently, one client's bytes
//! become the start of another's request.

use std::io::{Read, Write};
use std::time::Duration;

use serde_json::json;

use super::Run;
use crate::Result;
use crate::gateway::{Gateway, free_ports};
use crate::http::{Target, connect_within};
use crate::origin::Origin;
use crate::traffic::{one_backend, push, route};

/// How long a silent connection is given before it is taken to be waiting.
const PATIENCE: Duration = Duration::from_millis(1500);

/// A name, how many requests it may become, and the bytes. `@` is a path of
/// the case's own, by which the backend's share is told apart.
const CASES: &[(&str, usize, &str)] = &[
    ("two requests in one write", 2, "GET @1 HTTP/1.1\r\nHost: a\r\n\r\nGET @2 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"),
    ("HTTP/1.0", 1, "GET @ HTTP/1.0\r\n\r\n"),
    ("HTTP/1.0 kept alive", 1, "GET @ HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"),
    ("no Host", 1, "GET @ HTTP/1.1\r\n\r\n"),
    ("two Hosts", 1, "GET @ HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
    ("a Host with a space", 1, "GET @ HTTP/1.1\r\nHost: a b\r\n\r\n"),
    ("a Host with credentials", 1, "GET @ HTTP/1.1\r\nHost: user@a\r\n\r\n"),
    ("an absolute target and another Host", 1, "GET http://b.example@ HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("HTTP/0.9", 1, "GET @\r\n\r\n"),
    ("HTTP/2.0 in a request line", 1, "GET @ HTTP/2.0\r\nHost: a\r\n\r\n"),
    ("HTTP/1.2", 1, "GET @ HTTP/1.2\r\nHost: a\r\n\r\n"),
    ("a tab in the request line", 1, "GET\t@\tHTTP/1.1\r\nHost: a\r\n\r\n"),
    ("two spaces in the request line", 1, "GET  @ HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("a space in the target", 1, "GET @ x HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("a lower-case method", 1, "get @ HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("a method with a colon", 1, "GE:T @ HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("CONNECT", 1, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"),
    ("OPTIONS *", 1, "OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("a target without a slash", 1, "GET x HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("a fragment in the target", 1, "GET @#x HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("an invalid escape", 1, "GET @%zz HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("raw UTF-8 in the target", 1, "GET @é HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("bare line feeds", 1, "GET @ HTTP/1.1\nHost: a\n\n"),
    ("a blank line first", 1, "\r\nGET @ HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("a bare carriage return in a value", 1, "GET @ HTTP/1.1\r\nHost: a\r\nX: a\rb\r\n\r\n"),
    ("a NUL in a value", 1, "GET @ HTTP/1.1\r\nHost: a\r\nX: a\0b\r\n\r\n"),
    ("a folded header", 1, "GET @ HTTP/1.1\r\nHost: a\r\nX: a\r\n b\r\n\r\n"),
    ("a space before the colon", 1, "GET @ HTTP/1.1\r\nHost: a\r\nX : a\r\n\r\n"),
    ("a header without a colon", 1, "GET @ HTTP/1.1\r\nHost: a\r\nX\r\n\r\n"),
    ("a header without a name", 1, "GET @ HTTP/1.1\r\nHost: a\r\n: a\r\n\r\n"),
    ("an underscore in a name", 1, "GET @ HTTP/1.1\r\nHost: a\r\nX_Forwarded_For: 1.2.3.4\r\n\r\n"),
    // RFC 9112, 6.1: the connection MUST close after such a request. The Go
    // gateway frames it by the coding, which is right, and then reads on.
    (
        "a length and a coding",
        2,
        "POST @ HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET @smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
    ),
    (
        "a coding and a length",
        2,
        "POST @ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\nGET @smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
    ),
    (
        "two different lengths",
        1,
        "POST @ HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nContent-Length: 44\r\n\r\nGET @smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
    ),
    ("the same length twice", 1, "POST @ HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"),
    ("a list of lengths", 1, "POST @ HTTP/1.1\r\nHost: a\r\nContent-Length: 1, 1\r\n\r\nx"),
    ("a signed length", 1, "POST @ HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\nx"),
    ("a negative length", 1, "POST @ HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\nx"),
    ("a hexadecimal length", 1, "POST @ HTTP/1.1\r\nHost: a\r\nContent-Length: 0x1\r\n\r\nx"),
    ("a length past 64 bits", 1, "POST @ HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999\r\n\r\nx"),
    (
        "a coding twice",
        1,
        "POST @ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    ),
    ("a coding that is not one", 1, "POST @ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n"),
    ("chunked not last", 1, "POST @ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n"),
    (
        "a coding with a space before the colon",
        1,
        "POST @ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\nGET @smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
    ),
    (
        "a coding after a vertical tab",
        1,
        "POST @ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \x0bchunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\nGET @smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
    ),
    (
        "a coding in HTTP/1.0",
        1,
        "POST @ HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\nGET @smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
    ),
    (
        "the length named in Connection",
        1,
        "POST @ HTTP/1.1\r\nHost: a\r\nConnection: close, Content-Length\r\nContent-Length: 1\r\n\r\nx",
    ),
    (
        "chunk extensions",
        1,
        "POST @ HTTP/1.1\r\nHost: a\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n1;a=b\r\nx\r\n0\r\n\r\n",
    ),
    ("a chunk size that is not one", 1, "POST @ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nx\r\n0\r\n\r\n"),
    ("a chunk size with a prefix", 1, "POST @ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0x1\r\nx\r\n0\r\n\r\n"),
    ("a chunk longer than its size", 1, "POST @ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nxyz\r\n0\r\n\r\n"),
    (
        "chunks with bare line feeds",
        1,
        "POST @ HTTP/1.1\r\nHost: a\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n1\nx\n0\n\n",
    ),
    (
        "trailers",
        1,
        "POST @ HTTP/1.1\r\nHost: a\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n1\r\nx\r\n0\r\nX-T: 1\r\n\r\n",
    ),
    ("a body on GET", 1, "GET @ HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 1\r\n\r\nx"),
    (
        "a promise to wait for permission",
        1,
        "POST @ HTTP/1.1\r\nHost: a\r\nConnection: close\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\nx",
    ),
    (
        "an expectation nobody meets",
        1,
        "POST @ HTTP/1.1\r\nHost: a\r\nConnection: close\r\nExpect: cake\r\nContent-Length: 1\r\n\r\nx",
    ),
    ("half a body", 1, "POST @ HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nx"),
    (
        "an upgrade to HTTP/2 in the clear",
        1,
        "GET @ HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
    ),
    ("a TLS hello", 1, "\x16\x03\x01\0\x05hello"),
];

/// Runs it.
pub fn run(run: &mut Run<'_>) -> Result<()> {
    let origin = Origin::start("app")?;
    let [web] = free_ports()?;
    let mut config = one_backend(web, &origin);
    push(&mut config.routes, route("all", "PathPrefix(`/`)", "app", &[]));
    let gateway = Gateway::start(run.binary, config)?;
    gateway.wait_listening(web)?;
    let mut cases: Vec<(String, usize, Vec<u8>)> =
        CASES.iter().map(|(name, most, text)| ((*name).to_owned(), *most, text.as_bytes().to_vec())).collect();
    for (name, size) in [("a target of 9 KiB", 9 << 10), ("a target of 2 MiB", 2 << 20)] {
        cases.push((name.into(), 1, format!("GET @?{} HTTP/1.1\r\nHost: a\r\n\r\n", "a".repeat(size)).into_bytes()));
    }
    for (name, count) in [("90 headers", 90), ("2000 headers", 2000), ("60000 headers", 60_000)] {
        let headers: String = (0..count).map(|i| format!("X-{i}: value-of-{i}\r\n")).collect();
        cases.push((name.into(), 1, format!("GET @ HTTP/1.1\r\nHost: a\r\n{headers}\r\n").into_bytes()));
    }
    // Most of these wait out the patience, so they wait together.
    let heard: Vec<Result<Heard>> = std::thread::scope(|scope| {
        let waiting: Vec<_> = cases
            .iter()
            .enumerate()
            .map(|(nth, (_, _, bytes))| {
                let wire = place(bytes, nth);
                scope.spawn(move || speak(web, &wire))
            })
            .collect();
        waiting.into_iter().map(|w| w.join().unwrap_or_else(|_| Err("a case panicked".into()))).collect()
    });
    let seen = origin.drain();
    for (nth, ((name, most, _), heard)) in cases.iter().zip(heard).enumerate() {
        let heard = heard.map_err(|e| format!("{name}: {e}"))?;
        let path = format!("/case-{nth}/");
        let lines: Vec<String> = seen
            .iter()
            .filter(|s| s.line.contains(&path))
            .map(|s| s.line.replace(&path, "/case/").chars().take(120).collect())
            .collect();
        run.claim(lines.len() <= *most, || format!("{name}: became {} requests to the backend: {lines:?}", lines.len()));
        let finals = heard.statuses.iter().filter(|s| **s >= 200).count();
        run.claim(finals <= *most, || format!("{name}: was answered {finals} times: {:?}", heard.statuses));
        run.claim(!heard.statuses.contains(&500), || format!("{name}: answered 500"));
        run.records.add(name.clone(), json!({"answers": heard.statuses, "closed": heard.closed, "backend": lines}))?;
    }
    let after = crate::http::Request::new("GET", "/after").send(&Target::plain(web))?;
    run.claim(after.status == 200, || format!("after all of it the gateway answers {}", after.status));
    Ok(())
}

/// What came back on one connection.
struct Heard {
    statuses: Vec<u16>,
    closed: bool,
}

fn place(bytes: &[u8], nth: usize) -> Vec<u8> {
    let path = format!("/case-{nth}/");
    let mut out = Vec::with_capacity(bytes.len() + 32);
    for &b in bytes {
        // The one address in the cases, user@a, is meant as it stands.
        if b == b'@' && !out.ends_with(b"user") {
            out.extend_from_slice(path.as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

fn speak(port: u16, bytes: &[u8]) -> Result<Heard> {
    let mut stream = connect_within(&Target::plain(port), PATIENCE)?;
    // Refused before it was all sent: what came back says so.
    let _ = stream.write_all(bytes);
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    let closed = loop {
        match stream.read(&mut chunk) {
            Ok(0) => break true,
            Ok(n) => out.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            Err(e) => {
                break !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut);
            }
        }
    };
    Ok(Heard { statuses: statuses(&out), closed })
}

/// The status of every answer in what was received. Bodies here never hold a
/// status line: the backend echoes requests, and a request has none.
fn statuses(bytes: &[u8]) -> Vec<u16> {
    let text = String::from_utf8_lossy(bytes);
    text.split("HTTP/1.").skip(1).filter_map(|rest| rest.get(2..5)?.parse().ok()).collect()
}
