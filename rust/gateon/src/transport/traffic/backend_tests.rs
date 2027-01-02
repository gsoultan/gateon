// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a backend gets, and how much of it at once.

use std::net::SocketAddr;
use std::time::Duration;

use beerus::Result;
use gateon_proto::v1::{self, ProxyProtocolVersion, Target};
use kinetio::net::{TcpListener, TcpStream};
use kinetio::time::timeout;

use super::tests::{Around, ask, with_all, with_env};
use crate::domain::cause::Cause;
use crate::domain::fail::invalid;
use crate::usecase::Control;
use crate::usecase::object_tests::service;

pub(super) const SHORT: Duration = Duration::from_millis(100);
pub(super) const LONG: Duration = Duration::from_secs(20);

/// A backend that the test itself is.
pub(super) struct Own(TcpListener);

impl Own {
    /// Puts it behind the route, told who the client is as `target` says.
    pub(super) fn new(control: &Control, scheme: &str, target: Target) -> Result<Self> {
        let own = Self(TcpListener::bind("127.0.0.1:0")?);
        own.set(control, scheme, target)?;
        Ok(own)
    }

    fn set(&self, control: &Control, scheme: &str, target: Target) -> Result<()> {
        let url = format!("{scheme}://{}", self.0.local_addr()?);
        let targets = vec![Target { url, weight: 1, ..target }];
        control.save_object(v1::Service { weighted_targets: targets, ..service("app", "http://unused") }, true)?;
        Ok(())
    }

    /// The next connection, and all that came before the end of a head.
    pub(super) async fn next(&self, within: Duration) -> Result<(TcpStream, Vec<u8>)> {
        let (stream, _) = timeout(within, self.0.accept()).await.map_err(|_| invalid("nobody came"))??;
        let mut all = Vec::new();
        while !all.ends_with(b"\r\n\r\n") || all.len() < 20 {
            let (read, piece) = timeout(LONG, stream.read(Vec::with_capacity(4096))).await.map_err(|_| invalid("no head"))?;
            if read? == 0 {
                return Err(invalid("it ended"));
            }
            all.extend_from_slice(&piece);
        }
        Ok((stream, all))
    }
}

pub(super) async fn say(stream: &TcpStream, answer: &str) -> Result<()> {
    Ok(stream.write_all(answer.as_bytes().to_vec()).await.0?)
}

pub(super) const DONE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

pub(super) fn get(to: SocketAddr, head: &'static str) -> kinetio::JoinHandle<Result<(String, Vec<u8>)>> {
    kinetio::spawn(async move { ask(to, head, "").await })
}

pub(super) async fn head(asked: kinetio::JoinHandle<Result<(String, Vec<u8>)>>) -> Result<String> {
    asked.await.map_err(|_| invalid("it was stopped"))?.map(|(head, _)| head)
}

#[test]
fn a_backend_gets_no_more_at_once_than_it_may() -> Result<()> {
    let one = |env: &mut crate::config::Env| env.traffic.at_backends = (Some(1), LONG);
    with_env(
        one,
        |_| Ok(()),
        &[],
        async |to, Around { control, .. }| {
            let own = Own::new(&control, "http", Target::default())?;
            let first = get(to, "GET /r/1");
            let (stream, _) = own.next(LONG).await?;
            let second = get(to, "GET /r/2");
            assert!(own.next(SHORT).await.is_err(), "it has to wait");
            say(&stream, DONE).await?;
            drop(stream);
            assert!(head(first).await?.starts_with("http/1.1 200"));
            let (stream, asked) = own.next(LONG).await?;
            assert!(asked.starts_with(b"GET /r/2 "), "{}", String::from_utf8_lossy(&asked));
            say(&stream, DONE).await?;
            assert!(head(second).await?.starts_with("http/1.1 200"));
            drop(stream);
            // What goes on over another protocol is no request any more. One
            // that only asks for that, is.
            let socket = TcpStream::connect(to).await?;
            say(&socket, "GET /r/3 HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n").await?;
            let (stream, _) = own.next(LONG).await?;
            let other = get(to, "GET /r/4");
            assert!(own.next(SHORT).await.is_err(), "it asks, and has no answer yet");
            say(&stream, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n").await?;
            let (free, _) = own.next(LONG).await?;
            say(&free, DONE).await?;
            assert!(head(other).await?.starts_with("http/1.1 200"));
            say(&stream, "still here").await?;
            let (_, heard) = socket.read(Vec::with_capacity(4096)).await;
            assert!(heard.starts_with(b"HTTP/1.1 101 "), "{}", String::from_utf8_lossy(&heard));
            Ok(())
        },
    )
}

#[test]
fn who_waits_too_long_is_told_to_come_again() -> Result<()> {
    let one = |env: &mut crate::config::Env| env.traffic.at_backends = (Some(1), SHORT);
    let again: super::tests::Set<'_> = ("again", "retry", &[("attempts", "3")]);
    with_env(
        one,
        |_| Ok(()),
        &[again],
        async |to, Around { control, .. }| {
            let own = Own::new(&control, "http", Target::default())?;
            let first = get(to, "GET /r/1");
            let (stream, _) = own.next(LONG).await?;
            let (said, body) = ask(to, "GET /r/2", "").await?;
            assert!(said.starts_with("http/1.1 503") && said.contains("\r\nretry-after: 1\r\n"), "{said}");
            assert_eq!(body, b"service busy, retry shortly\n");
            say(&stream, DONE).await?;
            assert!(head(first).await?.starts_with("http/1.1 200"));
            let plan = control.plan();
            let backend = plan.pool("app").and_then(|pool| pool.backends.first()).ok_or_else(|| invalid("no backend"))?;
            let count = |of: &std::sync::atomic::AtomicU64| of.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!((count(&backend.requests), count(&backend.errors)), (1, 0), "it has done nothing wrong");
            assert_eq!(crate::transport::flow::refused_for(&plan, Cause::Full), 1);
            Ok(())
        },
    )
}

#[test]
fn a_backend_is_told_first_who_the_client_is() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[],
        async |to, Around { control, .. }| {
            let target = |version| Target { proxy_protocol_enabled: true, proxy_protocol_version: version, ..Target::default() };
            let own = Own::new(&control, "http", target(ProxyProtocolVersion::Unspecified))?;
            // The connection of one client is not used for another, even if the
            // backend would keep it.
            let mut kept = Vec::new();
            for (sent, client) in
                [("GET /r/1\nX-Forwarded-For: 11.0.0.7", "11.0.0.7"), ("GET /r/1\nX-Forwarded-For: 11.0.0.8", "11.0.0.8")]
            {
                let asked = get(to, sent);
                let (stream, came) = own.next(LONG).await?;
                let came = String::from_utf8_lossy(&came).into_owned();
                let (line, rest) = came.split_once("\r\n").unwrap_or_default();
                let port = own.0.local_addr()?.port().to_string();
                assert!(line.starts_with(&format!("PROXY TCP4 {client} 127.0.0.1 ")) && line.ends_with(&port), "{line}");
                assert!(rest.starts_with("GET /r/1 HTTP/1.1\r\n"), "{rest}");
                say(&stream, DONE).await?;
                kept.push(stream);
                assert!(head(asked).await?.starts_with("http/1.1 200"));
            }
            own.set(&control, "http", target(ProxyProtocolVersion::V2))?;
            let asked = get(to, "GET /r/1\nX-Forwarded-For: 11.0.0.7");
            let (stream, came) = own.next(LONG).await?;
            assert_eq!(came.get(..20), Some(b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x0b\0\0\x07".as_slice()));
            assert!(came.get(28..).is_some_and(|rest| rest.starts_with(b"GET /r/1 ")));
            say(&stream, DONE).await?;
            assert!(head(asked).await?.starts_with("http/1.1 200"));
            // One connection over HTTP/2 is for many clients.
            assert!(control.plan().troubles.is_empty());
            own.set(&control, "h2c", target(ProxyProtocolVersion::V2))?;
            assert!(control.plan().troubles.iter().any(|why| why.contains("who the client is")), "{:?}", control.plan().troubles);
            Ok(())
        },
    )
}
