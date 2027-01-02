// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is counted of the requests that go through the gateway.

use std::time::Duration;

use beerus::Result;
use kinetio::net::TcpStream;
use kinetio::time::sleep;
use kinetio_http::json::{ToJson, Value, from_slice, to_vec};

use super::tests::{Around, Set, ask, with_all};
use crate::domain::fail::invalid;
use crate::domain::ranked::Sums;
use crate::transport::exposition;
use crate::transport::flow::{self, Funnel, Middlewares};
use crate::usecase::Control;
use crate::usecase::object_tests::middleware;

/// What a line of the metrics says that begins like this; nothing when there
/// is none.
fn says(control: &Control, line: &str) -> Option<f64> {
    let text = exposition::text(control);
    text.lines().find_map(|one| one.strip_prefix(&format!("gateon_{line} "))?.parse().ok())
}

fn all(control: &Control, wanted: &[(&str, f64)]) {
    for (line, count) in wanted {
        assert_eq!(says(control, line), Some(*count), "{line} in\n{}", exposition::text(control));
    }
}

fn shown(of: &impl ToJson) -> Result<Value> {
    from_slice(&to_vec(of)).map_err(|e| invalid(e.to_string()))
}

fn number(of: &Value, name: &str) -> u64 {
    of.get(name).and_then(Value::as_number).and_then(|n| n.as_u64()).unwrap_or(u64::MAX)
}

/// The numbers of the funnel that are not zero.
fn funnel(control: &Control) -> Result<Vec<(&'static str, u64)>> {
    const NAMES: [&str; 20] = [
        "httpIngress",
        "allowed",
        "refused",
        "answered",
        "wafBlocked",
        "fastPathBlocked",
        "rateLimited",
        "geoipBlocked",
        "authFailures",
        "turnstileFailures",
        "hmacFailures",
        "botBlocked",
        "fileSecurityBlocked",
        "deceptionBlocked",
        "mitigationBlocked",
        "advancedSecurityBlocked",
        "otherRefused",
        "totalMitigated",
        "serverErrors",
        "xdpPacketsDropped",
    ];
    let funnel = shown(&Funnel::from(&control.measures()))?;
    Ok(NAMES.map(|name| (name, number(&funnel, name))).into_iter().filter(|(_, count)| *count > 0).collect())
}

#[test]
fn packets_that_the_kernel_dropped_are_counted_apart() -> Result<()> {
    let dir = crate::scratch::Dir::new()?;
    let control = crate::usecase::object_tests::started(&dir)?;
    let mut of = control.measures();
    of.drops = vec![("shunned_ip", 5), ("syn_flood", 0), ("rate_limited", 2)];
    let funnel = shown(&Funnel::from(&of))?;
    assert_eq!((number(&funnel, "xdpPacketsDropped"), number(&funnel, "totalMitigated")), (7, 0));
    let drops = String::from_utf8(to_vec(&Middlewares::from(&of))).unwrap_or_default();
    assert!(
        drops.contains(r#""ebpfDroppedPackets":[{"label":"shunned_ip","value":5},{"label":"rate_limited","value":2}]"#),
        "{drops}"
    );
    Ok(())
}

/// What became of four requests, of which the backend had one.
const EACH_ONCE: [(&str, u64); 7] = [
    ("httpIngress", 4),
    ("allowed", 1),
    ("refused", 3),
    ("rateLimited", 1),
    ("authFailures", 1),
    ("otherRefused", 1),
    ("totalMitigated", 3),
];

#[test]
fn a_request_is_counted_once_by_what_became_of_it() -> Result<()> {
    let auth: Set<'_> = ("in", "auth", &[("type", "basic"), ("users", "a:b")]);
    let limit: Set<'_> = ("limit", "ratelimit", &[("requests_per_minute", "1"), ("burst", "2")]);
    with_all(
        |_| Ok(()),
        &[limit, auth, ("keep", "cache", &[("ttl_seconds", "60")])],
        async |to, Around { control, .. }| {
            for (head, body, status) in [
                ("POST /r/a\nAuthorization: Basic YTpi", "twelve bytes", "200"),
                ("GET /r/a", "", "401"),
                ("GET /r/a", "", "429"),
                ("GET /elsewhere", "", "404"),
            ] {
                assert_eq!(ask(to, head, body).await?.0.get(9..12), Some(status), "{head}");
            }
            let route = r#"route="r",service="app""#;
            all(
                &control,
                &[
                    (&format!(r#"requests_total{{{route},method="POST",status_code="200"}}"#), 1.0),
                    (&format!(r#"requests_total{{{route},method="GET",status_code="401"}}"#), 1.0),
                    (&format!(r#"requests_total{{{route},method="GET",status_code="429"}}"#), 1.0),
                    (r#"requests_total{route="gateon-web",service="",method="GET",status_code="404"}"#, 1.0),
                    (&format!(r#"request_duration_seconds_count{{{route},method="GET"}}"#), 2.0),
                    (&format!(r#"request_duration_seconds_bucket{{{route},method="GET",le="+Inf"}}"#), 2.0),
                    (r#"ttfb_seconds_count{route="r"}"#, 3.0),
                    (r#"request_bytes_total{route="r",direction="in"}"#, 12.0),
                    (r#"request_failures_total{route="r",reason="auth:basic"}"#, 1.0),
                    (r#"request_failures_total{route="gateon-web",reason="no_route"}"#, 1.0),
                    (r#"middleware_auth_failures_total{route="r",auth_type="basic"}"#, 1.0),
                    (r#"middleware_ratelimit_rejected_total{route="r",limiter_type="local"}"#, 1.0),
                    (r#"request_outcomes_total{outcome="forwarded"}"#, 1.0),
                    (r#"request_outcomes_total{outcome="refused"}"#, 3.0),
                    (r#"entrypoint_requests_total{entrypoint="web",status_code="404"}"#, 1.0),
                    (r#"entrypoint_request_duration_seconds_count{entrypoint="web"}"#, 4.0),
                    (r#"entrypoint_requests_in_flight{entrypoint="web"}"#, 0.0),
                    (r#"requests_in_flight{route="r"}"#, 0.0),
                    (r#"requests_by_protocol_total{protocol="http1"}"#, 4.0),
                ],
            );
            assert_eq!(funnel(&control)?, EACH_ONCE);
            // What was counted is there after the configuration has changed.
            control.save_object(middleware("new", "compress", &[]), true)?;
            assert_eq!(funnel(&control)?, EACH_ONCE);
            assert_eq!(says(&control, r#"ttfb_seconds_count{route="r"}"#), Some(3.0));
            Ok(())
        },
    )
}

#[test]
fn what_is_kept_or_made_smaller_or_sent_again_is_counted() -> Result<()> {
    let keep: Set<'_> = ("keep", "cache", &[("ttl_seconds", "60")]);
    let pack: Set<'_> = ("pack", "compress", &[("min_response_body_bytes", "1")]);
    with_all(
        |_| Ok(()),
        &[keep, pack, ("again", "retry", &[("attempts", "2")])],
        async |to, Around { control, origin, .. }| {
            *origin.given.borrow_mut() = Some((vec![("content-type", "text/plain")], vec![vec![b'a'; 5_000]]));
            origin.failing.set(1);
            let mut sent = 0;
            for _ in 0..2 {
                sent += ask(to, "GET /r/a\nAccept-Encoding: gzip", "").await?.1.len();
            }
            for _ in 0..2 {
                origin.failing.set(2);
                assert!(ask(to, "GET /r/b", "").await?.0.starts_with("http/1.1 503"));
            }
            let plan = control.plan();
            let of =
                plan.tallies().find(|(route, ..)| *route == "r").map(|(.., tally)| tally).ok_or_else(|| invalid("no route"))?;
            assert_eq!((of.hits.get(), of.misses.get(), of.retried.get(), of.gave_up.get()), (1, 3, 1, 2));
            assert_eq!(of.unpacked.get(), 10_000);
            assert_eq!((of.packed.get(), of.sent.get()), (sent as u64, sent as u64));
            all(
                &control,
                &[
                    (r#"middleware_cache_hits_total{route="r"}"#, 1.0),
                    (r#"middleware_cache_misses_total{route="r"}"#, 3.0),
                    (r#"middleware_compress_bytes_in_total{route="r"}"#, 10_000.0),
                    (r#"retries_total{route="r",outcome="success"}"#, 1.0),
                    (r#"retries_total{route="r",outcome="failure"}"#, 2.0),
                ],
            );
            let wanted = [("httpIngress", 4), ("allowed", 3), ("answered", 1), ("serverErrors", 2)];
            assert_eq!(funnel(&control)?, wanted);
            let middlewares = shown(&Middlewares::from(&control.measures()))?;
            assert_eq!((number(&middlewares, "cacheHits"), number(&middlewares, "retriesSuccess")), (1, 1));
            assert_eq!(number(&middlewares, "compressBytesIn"), 10_000);
            let routed = shown(&flow::routed(&control.plan()))?;
            let one = routed.as_array().and_then(|all| all.first()).ok_or_else(|| invalid("no route"))?;
            assert_eq!((number(one, "requests"), number(one, "errors"), number(one, "inFlight")), (4, 2, 0));
            assert_eq!(one.get("statusCodes").map(|codes| (number(codes, "200"), number(codes, "503"))), Some((2, 2)));
            Ok(())
        },
    )
}

#[test]
fn an_attack_is_counted_by_the_rule_that_found_it() -> Result<()> {
    const ATTACK: &str = "GET /r/a?id=1%27%20UNION%20SELECT%20password%20FROM%20users--";
    let blocked = r#"middleware_waf_blocked_total{route="r",rule_id=""#;
    let would = r#"middleware_waf_would_block_total{route="r",rule_id=""#;
    let strict: &[(&str, &str)] = &[("origins", "a.example")];
    let watching: &[(&str, &str)] = &[("origins", "a.example"), ("audit_only", "true")];
    for (how, line, other, wanted) in [
        (strict, blocked, would, &[("httpIngress", 1), ("refused", 1), ("wafBlocked", 1), ("totalMitigated", 1)][..]),
        (watching, would, blocked, &[("httpIngress", 1), ("allowed", 1)]),
    ] {
        with_all(
            |_| Ok(()),
            &[("wall", "waf", how)],
            async |to, Around { control, .. }| {
                ask(to, ATTACK, "").await?;
                let text = exposition::text(&control);
                let of = |line: &str| text.lines().filter(|one| one.starts_with(&format!("gateon_{line}"))).count();
                assert_eq!((of(line), of(other)), (1, 0), "{text}");
                assert!(!text.contains("UNION") && text.contains("category=\"sqli\""), "{text}");
                assert_eq!(funnel(&control)?, wanted);
                Ok(())
            },
        )?;
    }
    Ok(())
}

/// Waits until so many requests run.
async fn until(control: &Control, want: f64) {
    let running = || says(control, r#"requests_in_flight{route="r"}"#);
    for _ in 0..500 {
        if running() == Some(want) {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(running(), Some(want));
}

#[test]
fn one_that_goes_on_is_counted_as_running_and_one_whose_client_left_as_that() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[],
        async |to, Around { control, .. }| {
            let head = "GET /r/a HTTP/1.1\r\nHost: a.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
            let talk = TcpStream::connect(to).await?;
            talk.write_all(head.as_bytes().to_vec()).await.0?;
            until(&control, 1.0).await;
            assert!(talk.read(Vec::with_capacity(4096)).await.1.starts_with(b"HTTP/1.1 101"));
            talk.write_all(b"hello".to_vec()).await.0?;
            assert_eq!(talk.read(Vec::with_capacity(4096)).await.1, b"hello");
            sleep(Duration::from_millis(60)).await;
            drop(talk);
            until(&control, 0.0).await;
            let route = r#"route="r",service="app""#;
            all(
                &control,
                &[
                    (&format!(r#"requests_total{{{route},method="GET",status_code="101"}}"#), 1.0),
                    (&format!(r#"request_duration_seconds_bucket{{{route},method="GET",le="0.05"}}"#), 1.0),
                    (r#"request_bytes_total{route="r",direction="in"}"#, 5.0),
                    (r#"request_bytes_total{route="r",direction="out"}"#, 5.0),
                ],
            );
            let half = "POST /r/a HTTP/1.1\r\nHost: a.example\r\nContent-Length: 10\r\n\r\nhalf";
            let talk = TcpStream::connect(to).await?;
            talk.write_all(half.as_bytes().to_vec()).await.0?;
            until(&control, 1.0).await;
            drop(talk);
            until(&control, 0.0).await;
            all(
                &control,
                &[
                    (&format!(r#"requests_total{{{route},method="POST",status_code="499"}}"#), 1.0),
                    (r#"request_failures_total{route="r",reason="client_gone"}"#, 1.0),
                    (r#"request_bytes_total{route="r",direction="in"}"#, 9.0),
                    (r#"request_outcomes_total{outcome="refused"}"#, 0.0),
                ],
            );
            Ok(())
        },
    )
}

#[test]
fn who_asked_for_what_is_on_the_dashboard() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[("in", "auth", &[("type", "basic"), ("users", "a:b")])],
        async |to, Around { control, traffic, .. }| {
            let asks = [
                ("GET /r/a?q=secret\nAuthorization: Basic YTpi\nX-Forwarded-For: 203.0.113.7", "", "200"),
                ("POST /r/a\nAuthorization: Basic YTpi\nX-Forwarded-For: 203.0.113.7", "1234", "200"),
                ("GET /r/b\nX-Forwarded-For: 203.0.113.8", "", "401"),
                ("GET /made-up", "", "404"),
            ];
            for (head, body, status) in asks {
                assert_eq!(ask(to, head, body).await?.0.get(9..12), Some(status), "{head}");
            }
            assert_eq!(control.crowd().today.requests, 0);
            traffic.sweep();
            let crowd = control.crowd();
            let names = |all: &[(String, Sums)]| all.iter().map(|(name, sums)| (name.clone(), sums.requests)).collect::<Vec<_>>();
            let hosts = [("a.example".to_owned(), 3), ("(no route)".to_owned(), 1)];
            assert_eq!((names(&crowd.hosts), names(&crowd.hosts_lately)), (hosts.to_vec(), hosts.to_vec()));
            let clients: Vec<_> = crowd.clients.iter().map(|(ip, sums)| (ip.to_string(), sums.requests)).collect();
            assert_eq!(clients, [("203.0.113.7".into(), 2), ("127.0.0.1".into(), 1), ("203.0.113.8".into(), 1)]);
            let plan = control.plan();
            let all = plan.entry("web").ok_or_else(|| invalid("no entrypoint"))?.all.clone();
            let bytes = (all.taken.get(), all.sent.get());
            assert_eq!((crowd.today.requests, crowd.today.taken, crowd.today.sent), (4, bytes.0, bytes.1));
            assert!(bytes.0 == 4 && bytes.1 > 0 && crowd.today.micros > 0, "{crowd:?}");
            Ok(())
        },
    )
}
