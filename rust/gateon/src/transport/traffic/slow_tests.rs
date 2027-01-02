// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Clients that take their time over a request.

use std::net::SocketAddr;
use std::time::Duration;

use beerus::Result;
use gateon_proto::v1::Target;
use kinetio::net::{TcpListener, TcpStream};
use kinetio::time::{sleep, timeout};
use kinetio_http::{Config, CoreServer};

use super::backend_tests::{DONE, LONG, Own, say};
use super::tests::{Around, NoGate, Set, with_all};
use crate::domain::cause::Cause;
use crate::domain::fail::invalid;
use crate::usecase::{Door, Kind};

/// How long a client may take here, and longer than that.
const TIME: Duration = Duration::from_millis(300);
const LATE: Duration = Duration::from_millis(500);

/// Runs `test` with a backend of its own, behind an entrypoint that gives a
/// client little time.
fn hurried(middlewares: &[Set<'_>], test: impl AsyncFnOnce(SocketAddr, Own, &Around) -> Result<()>) -> Result<()> {
    let all = |_: &_| Ok(());
    with_all(all, middlewares, async |_, around| {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let at = listener.local_addr()?;
        let door = around.control.doors().into_iter().next().ok_or_else(|| invalid("there is no door"))?;
        assert!(door.kind == Kind::Http && door.has_tcp);
        let gateway = around.traffic.clone().serve(Door { reading: TIME, ..door }, NoGate);
        let served =
            kinetio::spawn(async move { drop(CoreServer::new(gateway, Config::default()).listen(listener).serve().await) });
        let own = Own::new(&around.control, "http", Target::default())?;
        let done = test(at, own, &around).await;
        served.abort();
        done
    })
}

const POST: &str = "POST /r/a HTTP/1.1\r\nHost: a.example\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\n";

async fn hear(stream: &TcpStream) -> Result<String> {
    let (read, piece) = timeout(LONG, stream.read(Vec::with_capacity(4096))).await.map_err(|_| invalid("nothing came"))?;
    read?;
    Ok(String::from_utf8_lossy(&piece).into_owned())
}

#[test]
fn a_body_has_to_come_in_time() -> Result<()> {
    hurried(&[], async |at, own, around| {
        let client = TcpStream::connect(at).await?;
        say(&client, POST).await?;
        let (backend, _) = own.next(LONG).await?;
        say(&client, "ab").await?;
        assert!(hear(&client).await?.starts_with("HTTP/1.1 408 "));
        // The backend does not get half of it for a whole, and did no wrong.
        assert_eq!((hear(&backend).await?, hear(&backend).await?), ("ab".into(), String::new()));
        let plan = around.control.plan();
        let backend = plan.pool("app").and_then(|pool| pool.backends.first()).ok_or_else(|| invalid("no backend"))?;
        assert_eq!(backend.errors.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(crate::transport::flow::refused_for(&plan, Cause::Slow), 1);

        let client = TcpStream::connect(at).await?;
        say(&client, POST).await?;
        let (backend, _) = own.next(LONG).await?;
        for piece in ["a", "bcd"] {
            sleep(TIME / 6).await;
            say(&client, piece).await?;
        }
        say(&backend, DONE).await?;
        assert!(hear(&client).await?.starts_with("HTTP/1.1 200 "));
        Ok(())
    })
}

#[test]
fn a_body_that_is_waited_for_has_to_come_in_time() -> Result<()> {
    let signed: Set<'_> = ("signed", "hmac", &[("secret", "0123456789abcdef0123456789abcdef"), ("header", "X-Signature")]);
    hurried(&[signed], async |at, own, _| {
        let client = TcpStream::connect(at).await?;
        let signature = "0".repeat(64);
        say(&client, &POST.replace("Content-Type", &format!("X-Signature: {signature}\r\nContent-Type"))).await?;
        say(&client, "abc").await?;
        assert!(hear(&client).await?.starts_with("HTTP/1.1 408 "));
        assert!(own.next(TIME / 6).await.is_err(), "nobody was asked");
        Ok(())
    })
}

#[test]
fn who_talks_with_a_backend_may_think_first() -> Result<()> {
    hurried(&[], async |at, own, _| {
        let client = TcpStream::connect(at).await?;
        say(&client, POST).await?;
        let (backend, _) = own.next(LONG).await?;
        say(&backend, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhe").await?;
        assert!(hear(&client).await?.starts_with("HTTP/1.1 200 "));
        sleep(LATE).await;
        say(&client, "what").await?;
        assert_eq!(hear(&backend).await?, "what");
        say(&backend, "re").await?;
        assert!(hear(&client).await?.ends_with("re"));
        Ok(())
    })
}

#[test]
fn who_speaks_another_protocol_may_think_too() -> Result<()> {
    hurried(&[], async |at, own, _| {
        let client = TcpStream::connect(at).await?;
        say(&client, "GET /r/a HTTP/1.1\r\nHost: a\r\nUpgrade: chat\r\nConnection: upgrade\r\n\r\n").await?;
        let (backend, _) = own.next(LONG).await?;
        say(&backend, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: chat\r\nConnection: upgrade\r\n\r\n").await?;
        assert!(hear(&client).await?.starts_with("HTTP/1.1 101 "));
        sleep(LATE).await;
        say(&client, "still here").await?;
        assert_eq!(hear(&backend).await?, "still here");
        Ok(())
    })
}
