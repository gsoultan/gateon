// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which requests are traced, and what is known of them afterwards.

use std::net::SocketAddr;
use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::v1;
use kinetio::future::{Either, select};
use kinetio::net::TcpListener;

use super::tests::{Around, ask, with_env};
use crate::config::Env;
use crate::usecase::settings_tests::note;
use crate::usecase::span_tests::{send_to, steps, take};
use crate::usecase::{Control, SpanWay};

/// Sends these through a gateway in such an environment, and gives the
/// `count` traces there are of them, from the oldest.
fn traced(change: impl FnOnce(&mut Env), count: usize, asks: &[&str]) -> Result<Vec<v1::Trace>> {
    let mut all = Vec::new();
    let test = async |to: SocketAddr, Around { control, origin, traffic }: Around| {
        let headers = vec![("content-type", "text/plain"), ("set-cookie", "sid=s3cr3t; Path=/")];
        *origin.given.borrow_mut() = Some((headers, vec![b"hello".to_vec()]));
        for head in asks {
            let _ = ask(to, head, "").await?;
        }
        // A request is noted once its answer has left.
        for _ in 0..200 {
            traffic.hand_traces_over();
            control.tend_traces()?;
            all = control.last_traces(&<_>::default())?.traces;
            if all.len() >= count.max(1) {
                break;
            }
            kinetio::time::sleep(Duration::from_millis(if count == 0 { 0 } else { 5 })).await;
        }
        all.reverse();
        Ok(())
    };
    with_env(change, |_| Ok(()), &[], test)?;
    assert_eq!(all.len(), count, "{all:?}");
    Ok(all)
}

#[test]
fn a_trace_tells_what_was_asked_and_answered_but_no_secret() -> Result<()> {
    let ja4 = "t13d1516h2_8daaf6152771_b186095e22b6";
    let head = format!(
        "POST /r/a?q=1&token=s3cr3t\nUser-Agent: some agent\nAuthorization: Bearer s3cr3t\nCookie: sid=s3cr3t\n\
         Referer: http://b.example/?api_key=s3cr3t\nX-Forwarded-For: 11.0.0.1\nX-JA4-Fingerprint: {ja4}"
    );
    let all = traced(|_| (), 1, &[&head])?;
    assert!(!format!("{all:?}").contains("s3cr3t"), "{all:?}");
    for one in all {
        assert_eq!((one.method.as_str(), one.path.as_str(), one.status.as_str()), ("POST", "/r/a", "200"));
        assert_eq!((one.service_name.as_str(), one.source_ip.as_str()), ("r", "11.0.0.1"));
        assert_eq!((one.user_agent.as_str(), one.ja4.as_str()), ("some agent", ja4));
        assert!(!one.id.is_empty() && !one.ja4h.is_empty() && one.request_uri.contains("q=1"), "{one:?}");
        assert!(one.request_headers.len() >= 6 && one.response_headers.len() >= 2, "{one:?}");
        let on_its_way = one.entrypoint_delay_ms + one.route_delay_ms + one.middleware_delay_ms + one.service_delay_ms;
        assert!(one.service_delay_ms > 0.0 && on_its_way > 0.0 && on_its_way <= one.duration_ms + 0.01, "{one:?}");
    }
    Ok(())
}

#[test]
fn of_those_that_go_well_some_are_traced_and_of_the_others_all() -> Result<()> {
    let asks = ["GET /r/1", "GET /r/2", "GET /nowhere", "GET /r/3", "GET /r/4"];
    let all = traced(|env| env.traces.one_in = Some(Some(2)), 3, &asks)?;
    let told: Vec<_> = all.iter().map(|one| (one.path.as_str(), one.status.as_str(), one.service_name.as_str())).collect();
    let [_, (path, status, of), _] = told.as_slice() else { return Ok(()) };
    assert_eq!((*path, *status), ("/nowhere", "404"));
    assert!(of.starts_with("gateon-"), "no route took it: {of}");
    Ok(())
}

#[test]
fn nothing_is_traced_where_nothing_is_to_be() -> Result<()> {
    traced(|env| env.traces.one_in = Some(None), 0, &["GET /r/1", "GET /nowhere"]).map(drop)
}

#[test]
fn a_collector_gets_what_the_gateway_does_not_keep() -> Result<()> {
    let test = async |to: SocketAddr, Around { control, traffic, .. }: Around| {
        let collector = TcpListener::bind("127.0.0.1:0")?;
        send_to(&control, &collector, "")?;
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let _ = ask(to, &format!("GET /r/a?token=s3cr3t\ntraceparent: {parent}"), "").await?;
        // A request is noted once its answer has left.
        let sending = async {
            for _ in 0..200 {
                traffic.hand_traces_over();
                let _ = control.tend_traces();
                control.send_spans(&mut SpanWay::default()).await;
                kinetio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let Either::Left(taken) = select(take(&collector, "200 OK"), sending).await else {
            return Err(Error::internal_msg("nothing was sent"));
        };
        let (letter, kept) = (taken?.1, control.last_traces(&<_>::default())?.traces);
        let steps = steps(&letter);
        assert_eq!((steps.len(), kept.len()), (1, 0));
        assert!(steps.iter().all(|step| step.name == "GET r" && step.trace_id.starts_with(&[0x4b, 0xf9])), "{steps:?}");
        assert!(!format!("{steps:?}").contains("s3cr3t"));
        Ok(())
    };
    with_env(|env| env.traces.one_in = Some(None), |_| Ok(()), &[], test)
}

#[test]
fn a_trace_has_the_bodies_where_somebody_debugs() -> Result<()> {
    let set = |is_on: bool| {
        move |control: &Control| {
            let debugger = Some(v1::DebuggerConfig { enabled: is_on, max_body_size: 24 });
            control.save_settings(v1::GlobalConfig { debugger, ..v1::GlobalConfig::default() }, true, note())
        }
    };
    for is_on in [true, false] {
        let test = async |to: SocketAddr, Around { control, origin, traffic }: Around| {
            let pieces = vec![b"{\"token\":\"s3c".to_vec(), b"r3t\",\"a\":\"0123456789\"}".to_vec()];
            *origin.given.borrow_mut() = Some((vec![("content-type", "application/json")], pieces));
            let _ = ask(to, "POST /r/a\nAccept-Encoding: gzip", "a=1&password=s3cr3t").await?;
            let one = loop {
                traffic.hand_traces_over();
                control.tend_traces()?;
                if let Some(one) = control.last_traces(&<_>::default())?.traces.pop() {
                    break one;
                }
                kinetio::time::sleep(Duration::from_millis(5)).await;
            };
            let wanted = ["a=1&password=[REDACTED]", "{\"token\":\"[REDACTED]\",\"a\":\"0\n[truncated]"];
            let wanted = if is_on { wanted } else { [""; 2] };
            assert_eq!([one.request_body.as_str(), one.response_body.as_str()], wanted);
            Ok(())
        };
        with_env(|_| (), set(is_on), &[], test)?;
    }
    Ok(())
}
