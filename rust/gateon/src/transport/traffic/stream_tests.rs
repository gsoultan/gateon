// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Answers that go on, and the time they have.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::v1::route::StreamMode;
use gateon_proto::v1::{self, Target};
use kinetio::net::TcpStream;
use kinetio::time::{sleep, timeout};

use super::backend_tests::{DONE, LONG, Own, SHORT, get, head, say};
use super::tests::{Around, with_all, with_env};
use crate::config::Env;
use crate::domain::cause::Cause;
use crate::domain::fail::invalid;
use crate::usecase::Control;
use crate::usecase::object_tests::{entrypoint, route};
use crate::usecase::settings_tests::note;

/// How long an entrypoint gives an answer here, and longer than that.
const TIME: Duration = Duration::from_millis(300);
const LATE: Duration = Duration::from_millis(500);

const EVENTS: &str = "Content-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked";

fn hurry(control: &Control, to: SocketAddr, mode: StreamMode) -> Result<()> {
    let time = TIME.subsec_millis().try_into().unwrap_or_default();
    control.save_object(v1::EntryPoint { write_timeout_ms: time, ..entrypoint("web", &to.to_string()) }, true)?;
    control.save_object(v1::Route { stream_mode: mode, ..route("r", "app", &[]) }, true)?;
    Ok(())
}

/// Whether an answer with these headers is still passed on when the time of
/// an answer is over.
async fn goes_on(to: SocketAddr, own: &Own, headers: &str) -> Result<bool> {
    let client = TcpStream::connect(to).await?;
    say(&client, "GET /r/a HTTP/1.1\r\nHost: a.example\r\n\r\n").await?;
    let (backend, _) = own.next(LONG).await?;
    let piece = if headers.contains("chunked") { "1\r\nA\r\n" } else { "A" };
    say(&backend, &format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\n{piece}")).await?;
    sleep(LATE).await;
    let _ = say(&backend, &piece.replace('A', "B")).await;
    let mut all = Vec::new();
    while !all.ends_with(b"B\r\n") {
        let (read, more) = timeout(LONG, client.read(Vec::with_capacity(4096))).await.map_err(|_| invalid("it hangs"))?;
        if !read.is_ok_and(|read| read > 0) {
            break;
        }
        all.extend_from_slice(&more);
    }
    let all = String::from_utf8_lossy(&all);
    assert!(all.starts_with("HTTP/1.1 200 ") && all.contains('A') && !all.ends_with("0\r\n\r\n"), "{all}");
    let is_on = all.ends_with("B\r\n");
    if is_on {
        say(&backend, "0\r\n\r\n").await?;
        timeout(LONG, client.read(Vec::with_capacity(16))).await.map_err(|_| invalid("it does not end"))?.0?;
    }
    Ok(is_on)
}

#[test]
fn a_route_says_which_answers_are_streams() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[],
        async |to, Around { control, .. }| {
            let own = Own::new(&control, "http", Target::default())?;
            let lines = "Content-Type: application/x-ndjson\r\nTransfer-Encoding: chunked";
            let stored = "Content-Type: text/event-stream\r\nContent-Length: 50";
            for (mode, headers, is_stream) in [
                (StreamMode::Auto, EVENTS, true),
                (StreamMode::Auto, lines, false),
                (StreamMode::Auto, stored, false),
                (StreamMode::Always, lines, true),
                (StreamMode::Never, EVENTS, false),
            ] {
                hurry(&control, to, mode)?;
                assert_eq!(goes_on(to, &own, headers).await?, is_stream, "{mode:?} {headers}");
            }
            let plan = control.plan();
            let backend = plan.pool("app").and_then(|pool| pool.backends.first()).ok_or_else(|| invalid("no backend"))?;
            assert_eq!(backend.errors.load(Ordering::Relaxed), 0, "the client may have been the slow one");
            assert_eq!(crate::transport::flow::refused_for(&plan, Cause::Silent), 3);
            Ok(())
        },
    )
}

#[test]
fn nothing_streams_for_ever() -> Result<()> {
    let endless = |env: &mut Env| (env.traffic.quiet_stream, env.traffic.longest_stream) = (None, None);
    with_env(
        endless,
        |_| Ok(()),
        &[],
        async |to, Around { control, .. }| {
            let own = Own::new(&control, "http", Target::default())?;
            hurry(&control, to, StreamMode::Always)?;
            let plan = control.plan();
            assert!(plan.troubles.iter().any(|why| why.contains("GATEON_STREAM_MAX_LIFETIME")), "{:?}", plan.troubles);
            assert!(!goes_on(to, &own, "Content-Type: a/b\r\nTransfer-Encoding: chunked").await?);
            Ok(())
        },
    )
}

/// Three backends, and how many of their connections are used again.
#[test]
fn no_more_connections_wait_than_may() -> Result<()> {
    for (most, is_kept) in [(0, [true; 3]), (2, [false, true, true])] {
        with_all(
            |_| Ok(()),
            &[],
            async |to, Around { control, .. }| {
                let share = i32::try_from(control.env().workers).map_err(Error::internal)?;
                let transport = Some(v1::TransportConfig { max_idle_conns: most * share, ..v1::TransportConfig::default() });
                let config = v1::GlobalConfig { transport, ..v1::GlobalConfig::default() };
                control.save_settings(config, true, note())?;
                let mut waiting = Vec::new();
                for _ in 0..3 {
                    let own = Own::new(&control, "http", Target::default())?;
                    let asked = get(to, "GET /r/1");
                    let (stream, _) = own.next(LONG).await?;
                    say(&stream, DONE).await?;
                    assert!(head(asked).await?.starts_with("http/1.1 200"));
                    waiting.push((own, stream));
                }
                for ((_, stream), is_kept) in waiting.iter().zip(is_kept) {
                    let is_closed = timeout(SHORT, stream.read(Vec::with_capacity(1))).await.is_ok();
                    assert_eq!(!is_closed, is_kept, "{most}");
                }
                Ok(())
            },
        )?;
    }
    Ok(())
}
