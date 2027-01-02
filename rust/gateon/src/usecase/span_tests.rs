// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a collector of traces gets, and what becomes of them when it takes
//! none.

use std::sync::Arc;
use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::otlp::{ExportTraceServiceRequest, Span, any_value::Value};
use gateon_proto::v1::OtelConfig;
use kinetio::future::join;
use kinetio::net::TcpListener;
use kinetio::time::timeout;
use kinetio_http::protobuf::Message;

use super::control::Control;
use super::object_tests::started_in;
use super::settings_tests::note;
use super::spans::SpanWay;
use super::trace_tests::trace;
use crate::config::Env;
use crate::domain::audit::now;
use crate::scratch;

const SOON: Duration = Duration::from_secs(5);

/// Takes one letter, answers it, and says what was asked and what came.
pub(crate) async fn take(listener: &TcpListener, status: &str) -> Result<(String, ExportTraceServiceRequest)> {
    let (tcp, _) = timeout(SOON, listener.accept()).await.map_err(Error::internal)??;
    let (mut all, mut wanted) = (Vec::new(), None);
    while wanted.is_none_or(|wanted| all.len() < wanted) {
        let (read, piece) = timeout(SOON, tcp.read(Vec::with_capacity(1 << 16))).await.map_err(Error::internal)?;
        if read? == 0 {
            break;
        }
        all.extend_from_slice(&piece);
        let head = String::from_utf8_lossy(&all).to_ascii_lowercase();
        let length = head.split_once("content-length: ").and_then(|(_, rest)| rest.split("\r\n").next()?.parse::<usize>().ok());
        let end = all.windows(4).position(|four| four == b"\r\n\r\n");
        wanted = end.zip(length).map(|(end, length)| end + 4 + length);
    }
    let end = all.windows(4).position(|four| four == b"\r\n\r\n").unwrap_or(all.len());
    let (head, body) = all.split_at_checked(end + 4).unwrap_or_default();
    let answer = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    tcp.write_all(answer.into_bytes()).await.0?;
    let letter = ExportTraceServiceRequest::decode(body).map_err(Error::internal)?;
    Ok((String::from_utf8_lossy(head).to_ascii_lowercase(), letter))
}

/// The steps in a letter.
pub(crate) fn steps(letter: &ExportTraceServiceRequest) -> Vec<Span> {
    let scopes = letter.resource_spans.iter().flat_map(|of| &of.scope_spans);
    scopes.flat_map(|scope| &scope.spans).filter_map(|span| Span::decode(span).ok()).collect()
}

/// Has the traces sent there.
pub(crate) fn send_to(control: &Control, listener: &TcpListener, service: &str) -> Result<()> {
    let mut config = control.show_settings(true);
    let endpoint = format!("http://{}", listener.local_addr()?);
    config.otel = Some(OtelConfig { enabled: true, endpoint, service_name: service.into() });
    control.save_settings(config, true, note())
}

fn names(letter: &ExportTraceServiceRequest) -> Vec<String> {
    steps(letter).into_iter().map(|step| step.name).collect()
}

fn opened(dir: &scratch::Dir) -> Result<Arc<Control>> {
    started_in(dir, |env| {
        env.traces.node = Some("gw-1".to_owned());
        env.traces.spans.headers = vec![("api-key".to_owned(), "abc".to_owned())];
    })
}

#[test]
fn a_collector_gets_every_trace_and_learns_whose_they_are() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let (control, mut way) = (opened(&dir)?, SpanWay::default());
        trace(&control, now(), "before", 200, "/a")?;
        send_to(&control, &listener, "edge")?;
        (0..600).try_for_each(|n| trace(&control, now(), &n.to_string(), 200, "/a"))?;
        let both = async { Ok::<_, Error>((take(&listener, "200 OK").await?, take(&listener, "200 OK").await?)) };
        let (((), taken), is_stored) = (join(control.send_spans(&mut way), both).await, control.last_traces(&<_>::default())?);
        let ((head, first), (_, second)) = taken?;
        assert!(head.starts_with("post /v1/traces http/1.1") && head.contains("api-key: abc"), "{head}");
        assert!(head.contains("content-type: application/x-protobuf"), "{head}");
        assert_eq!((steps(&first).len(), steps(&second).len()), (512, 88), "what came before it was on stays here");
        let whose = first.resource_spans.iter().filter_map(|of| of.resource.as_ref()).flat_map(|of| &of.attributes);
        let whose: Vec<_> = whose.filter_map(|one| Some((one.key.as_str(), one.value.clone()?.value?))).collect();
        assert!(whose.contains(&("service.name", Value::StringValue("edge".into()))), "{whose:?}");
        assert!(whose.contains(&("service.instance.id", Value::StringValue("gw-1".into()))), "{whose:?}");
        assert!(!is_stored.traces.is_empty(), "they are kept here as well");
        Ok(())
    })
}

#[test]
fn what_a_collector_has_no_time_for_is_sent_again_and_what_it_refuses_is_not() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let (control, mut way) = (opened(&dir)?, SpanWay::default());
        send_to(&control, &listener, "")?;
        trace(&control, now(), "one", 200, "/a")?;
        trace(&control, now(), "two", 201, "/a")?;
        for status in ["503 Service Unavailable", "400 Bad Request"] {
            let ((), taken) = join(control.send_spans(&mut way), take(&listener, status)).await;
            assert_eq!(names(&taken?.1), ["GET shop", "POST shop"], "{status}");
        }
        trace(&control, now(), "three", 201, "/a")?;
        let ((), taken) = join(control.send_spans(&mut way), take(&listener, "200 OK")).await;
        assert_eq!(names(&taken?.1), ["POST shop"]);
        let log = control.log_since(&mut 0).join("\n");
        assert_eq!(log.matches("does not take them").count(), 1, "once a minute is enough: {log}");
        assert!(log.contains("503") && log.contains("left_out"), "{log}");
        Ok(())
    })
}

#[test]
fn nobody_gets_them_who_is_not_to() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        // The settings refuse this address; a name could still lead there.
        let inside = |env: &mut Env| env.traces.spans.to = Some("http://169.254.169.254".to_owned());
        let control = started_in(&dir, inside)?;
        trace(&control, now(), "one", 200, "/a")?;
        control.send_spans(&mut SpanWay::default()).await;
        let log = control.log_since(&mut 0).join("\n");
        assert!(log.contains("metadata service"), "{log}");

        let dir = scratch::Dir::new()?;
        let control = opened(&dir)?;
        send_to(&control, &listener, "")?;
        assert!(control.sends_spans());
        let mut config = control.show_settings(true);
        config.otel.get_or_insert_default().enabled = false;
        control.save_settings(config, true, note())?;
        assert!(!control.sends_spans(), "its address is kept, and it is off");
        Ok(())
    })
}

#[test]
fn what_nobody_takes_has_an_end() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let control = opened(&dir)?;
        send_to(&control, &listener, "")?;
        let one = gateon_proto::v1::Trace { path: "/a".repeat(4_000), ..<_>::default() };
        (0..20).for_each(|_| control.tracing.spans.add(&one, 64 << 10));
        let ((), taken) = join(control.send_spans(&mut SpanWay::default()), take(&listener, "200 OK")).await;
        assert!((1..8).contains(&steps(&taken?.1).len()));
        // Switched off, none waits for the day it is on again.
        control.tracing.spans.add(&one, 64 << 10);
        let mut config = control.show_settings(true);
        config.otel = Some(OtelConfig::default());
        control.save_settings(config, true, note())?;
        control.send_spans(&mut SpanWay::default()).await;
        send_to(&control, &listener, "")?;
        trace(&control, now(), "one", 200, "/a")?;
        let ((), taken) = join(control.send_spans(&mut SpanWay::default()), take(&listener, "200 OK")).await;
        assert_eq!(names(&taken?.1), ["GET shop"]);
        Ok(())
    })
}
