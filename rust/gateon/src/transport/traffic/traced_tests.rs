// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which requests are traced, and what is known of them afterwards.

use std::net::SocketAddr;
use std::time::Duration;

use beerus::Result;
use gateon_proto::v1;

use super::tests::{Around, ask, with_env};
use crate::config::Env;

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
