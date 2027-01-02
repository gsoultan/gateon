// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Attacks on their way to a backend, and leaks on theirs out of it.

use std::io::Write;
use std::net::SocketAddr;

use beerus::Result;
use gateon_proto::v1;

use super::tests::{Around, Set, ask, with, with_all};

const ATTACK: &str = "GET /r/a?id=1%27%20UNION%20SELECT%20password%20FROM%20users--";
const CARD: &str = "4111 1111 1111 1111";

/// The status of an answer, and its body.
async fn get(to: SocketAddr, head: &str, body: &str) -> Result<(String, String)> {
    let (head, text) = ask(to, head, body).await?;
    let text = if head.contains("transfer-encoding: chunked") { joined(&text) } else { text };
    Ok((head.get(9..12).unwrap_or_default().to_owned(), String::from_utf8_lossy(&text).into_owned()))
}

/// The chunks of a body in one piece.
fn joined(mut chunks: &[u8]) -> Vec<u8> {
    let mut all = Vec::new();
    while let Some(end) = chunks.windows(2).position(|two| two == b"\r\n") {
        let size = chunks.get(..end).and_then(|line| std::str::from_utf8(line).ok());
        let size = size.and_then(|line| usize::from_str_radix(line, 16).ok()).unwrap_or(0);
        all.extend_from_slice(chunks.get(end + 2..end + 2 + size).unwrap_or_default());
        chunks = chunks.get(end + size + 4..).unwrap_or_default();
    }
    all
}

/// A client nobody knows yet.
fn client(head: &str, n: u32) -> String {
    format!("{head}\nX-Forwarded-For: 11.0.0.{n}")
}

#[test]
fn an_attack_does_not_reach_the_backend() -> Result<()> {
    let how =
        [("paranoia_level", "1"), ("origins", "a.example"), ("enable_body_entropy", "true"), ("request_body_limit", "200000")];
    with(&[("wall", "waf", &how)], async |to, origin| {
        let form = "POST /r/a\nContent-Type: application/x-www-form-urlencoded";
        let long = format!("text={}", "some words of a text ".repeat(5_000));
        for (head, body) in [("GET /r/a?q=union+of+states", ""), (form, "text=it's a text"), (form, &long)] {
            assert_eq!(get(to, head, body).await?.0, "200", "{head}");
            let asked = origin.asked.borrow().last().cloned().unwrap_or_default();
            assert!(asked.ends_with(body), "{} of {}", asked.len(), body.len());
        }
        assert!(origin.shown.borrow().contains("x-gateon-reputation: 100"));
        let before = origin.asked.borrow().len();
        let noise: String = (0..2000u32).filter_map(|n| char::from_u32(n * 7 % 128)).collect();
        let attack = format!("text=1' UNION SELECT password FROM users--&{long}");
        for (n, (head, body, status)) in [
            (ATTACK, "", "403"),
            (form, "text=1' UNION SELECT password FROM users--", "403"),
            (form, attack.as_str(), "403"),
            (form, noise.as_str(), "403"),
            (form, "a".repeat(200_001).as_str(), "413"),
            ("TRACE /r/a", "", "405"),
            ("GET /r/a\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.aaaaaaaaaaaaaaaaaaaa", "", "403"),
            ("OPTIONS /r/a?id=1%27%20UNION%20SELECT%20password%20FROM%20users--\nOrigin: https://a.b\nAccess-Control-Request-Method: PUT", "", "204"),
        ]
        .into_iter()
        .enumerate()
        {
            // Whoever asks first whether they may ask is told nothing.
            let said = if status == "204" { "" } else { "Forbidden by Security Policy\n" };
            let (is, text) = get(to, &client(head, n as u32), body).await?;
            assert_eq!((is.as_str(), text.as_str()), (status, said), "{n} {head}");
        }
        assert_eq!(origin.asked.borrow().len(), before);
        Ok(())
    })
}

#[test]
fn what_only_watches_refuses_nothing() -> Result<()> {
    let audit = [("audit_only", "true"), ("dlp", "true")];
    with(&[("wall", "waf", &audit), ("sql", "sqli_recognition", &[]), ("any", "threat_recognition", &[])], async |to, origin| {
        *origin.given.borrow_mut() = Some((Vec::new(), vec![CARD.into()]));
        for head in [ATTACK, "TRACE /r/a", "GET /r/a\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.aaaaaaaaaaaaaaaaaaaa"] {
            assert_eq!(get(to, head, "").await?, ("200".into(), CARD.into()), "{head}");
        }
        *origin.given.borrow_mut() =
            Some((vec![("content-type", "text/event-stream")], vec![format!("data: {CARD}\n\n").into()]));
        assert!(get(to, "GET /r/a", "").await?.1.contains(CARD));
        Ok(())
    })
}

#[test]
fn a_leak_stays_inside() -> Result<()> {
    let both = format!("{{\"card\": \"{CARD}\", \"name\": \"kept\"}}");
    let passwords = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";
    let json = || vec![("content-type", "application/json"), ("etag", "\"1\"")];
    let halves = || both.as_bytes().chunks(20).map(<[u8]>::to_vec).collect::<Vec<_>>();
    with(
        &[("wall", "waf", &[("dlp", "true"), ("dlp_action", "redact"), ("response_body_limit", "100000")])],
        async |to, origin| {
            let give = |headers, pieces| *origin.given.borrow_mut() = Some((headers, pieces));
            give(json(), halves());
            let (head, text) = ask(to, "GET /r/a", "").await?;
            assert_eq!(String::from_utf8_lossy(&text), "{\"card\": \"[REDACTED]\", \"name\": \"kept\"}");
            assert!(head.contains(&format!("\r\ncontent-length: {}\r\n", text.len())) && !head.contains("etag"), "{head}");
            // It is read though it is packed, and is asked for so that it can be.
            let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            packed.write_all(both.as_bytes())?;
            give([json(), vec![("content-encoding", "gzip")]].concat(), vec![packed.finish()?]);
            let (head, text) = ask(to, "GET /r/a\nAccept-Encoding: br, gzip", "").await?;
            assert!(String::from_utf8_lossy(&text).contains("[REDACTED]") && !head.contains("content-encoding"), "{head}");
            assert!(origin.shown.borrow().contains("accept-encoding: gzip\n"));
            // What somebody gets who has broken in, and what is too long to be
            // read to its end, is not mended.
            give(json(), vec![format!("{CARD}\n{passwords}").into()]);
            assert_eq!(get(to, "GET /r/a", "").await?, ("403".into(), "Forbidden by Security Policy\n".into()));
            give(json(), vec![format!("{CARD}{}", "a".repeat(60_000)).into(), "a".repeat(60_000).into()]);
            assert_eq!(get(to, "GET /r/a", "").await?.0, "403");
            let clean: String = "some words of a text ".repeat(20_000);
            give(json(), clean.as_bytes().chunks(70_000).map(<[u8]>::to_vec).collect());
            assert!(get(to, "GET /r/a", "").await? == ("200".into(), clean));
            // Events leave as they come.
            give(
                vec![("content-type", "text/event-stream")],
                vec![b"data: a\n\ndata: 4111 11".into(), b"11 1111 1111\n\ndata: b".into()],
            );
            assert_eq!(get(to, "GET /r/a", "").await?.1, "data: a\n\ndata: [REDACTED]\n\ndata: b");
            // A picture is what it is.
            give(vec![("content-type", "image/png")], halves());
            assert_eq!(get(to, "GET /r/a", "").await?.1, both);
            Ok(())
        },
    )?;
    with(&[("wall", "waf", &[("dlp", "true")])], async |to, origin| {
        *origin.given.borrow_mut() = Some((json(), halves()));
        let (head, text) = ask(to, "GET /r/a", "").await?;
        assert!(head.starts_with("http/1.1 403") && head.contains("text/plain") && !head.contains("etag"), "{head}");
        assert_eq!(text, b"Forbidden by Security Policy\n");
        *origin.given.borrow_mut() =
            Some((vec![("content-type", "text/event-stream")], vec![format!("data: a\n\ndata: {CARD}\n\n").into()]));
        assert!(!get(to, "GET /r/a", "").await?.1.contains(CARD));
        Ok(())
    })
}

#[test]
fn the_gateways_firewall_is_on_every_route_and_a_saved_rule_runs_at_once() -> Result<()> {
    let set = |control: &crate::usecase::Control| {
        let ip = std::net::Ipv4Addr::LOCALHOST.into();
        let note = crate::usecase::Note { who: "a".into(), ip, action: "update", resource: "settings", details: String::new() };
        let waf = v1::WafConfig { enabled: true, paranoia_level: 1, ..v1::WafConfig::default() };
        control.save_settings(v1::GlobalConfig { waf: Some(waf), ..v1::GlobalConfig::default() }, true, note)
    };
    with_all(set, &[], async |to, Around { control, .. }| {
        let word = "GET /r/a?q=evil";
        assert_eq!(get(to, &client(ATTACK, 1), "").await?.0, "403");
        assert_eq!(get(to, word, "").await?.0, "200");
        let definition = r#"{"targets":["args"],"operator":{"kind":"contains","pattern":"evil"},"severity":"critical","confidence":"high","msg":"m"}"#;
        let rule = v1::WafRule { name: "a".into(), directive: definition.into(), enabled: true, ..v1::WafRule::default() };
        let rule = control.add_waf_rule(Some(&rule))?;
        assert_eq!(get(to, &client(word, 2), "").await?.0, "403");
        control.remove_waf_rule(&rule.id)?;
        assert_eq!(get(to, &client(word, 3), "").await?.0, "200");
        Ok(())
    })
}

#[test]
fn what_an_attacker_did_is_known_and_a_recognition_says_nothing_of_it() -> Result<()> {
    with(&[("wall", "waf", &[])], async |to, origin| {
        assert_eq!(get(to, &client(ATTACK, 1), "").await?.0, "403");
        assert_eq!(get(to, &client("GET /r/a", 1), "").await?.0, "200");
        let shown = origin.shown.borrow().clone();
        assert!(shown.contains("x-gateon-reputation: ") && !shown.contains("x-gateon-reputation: 100"), "{shown}");
        Ok(())
    })?;
    with(&[("sql", "sqli_recognition", &[])], async |to, origin| {
        assert_eq!(get(to, &client(ATTACK, 1), "").await?.0, "200");
        assert!(!origin.shown.borrow().contains("x-gateon-reputation"));
        Ok(())
    })
}

/// What `/r` learned, and the lines of the sample, after these in turn.
fn learned(config: &[(&str, &str)], more: &[Set<'_>], asks: &[&str]) -> Result<(u64, String)> {
    let mut found = (0, String::new());
    let all = [&[("wall", "waf", config)], more].concat();
    with_all(
        |_| Ok(()),
        &all,
        async |to, Around { control, origin, .. }| {
            for (n, head) in asks.iter().enumerate() {
                origin.failing.set(u32::from(head.contains("broken")));
                let _ = ask(to, &format!("{head}\nX-Forwarded-For: 11.0.1.{n}"), "").await?;
            }
            // It is learned from once the answer has left.
            kinetio::time::sleep(std::time::Duration::from_millis(20)).await;
            let drafts = control.lessons().drafts().0;
            found = (
                drafts.first().map_or(0, |draft| draft.observed),
                String::from_utf8_lossy(&control.lessons().sample()).into_owned(),
            );
            Ok(())
        },
    )?;
    Ok(found)
}

#[test]
fn only_what_the_backend_took_is_learned_from() -> Result<()> {
    let on = &[("origins", "a.example"), ("schema_learning", "true"), ("corpus_sample_rate", "1")];
    let asks = [
        "GET /r/fine?page=1",
        "GET /r/broken",
        "GET /r/attack?id=1%27%20UNION%20SELECT%20password%20FROM%20users--",
        "GET /r/also",
    ];
    let (count, sample) = learned(on, &[], &asks)?;
    assert_eq!((count, sample.lines().count()), (2, 2), "{sample}");
    assert!(
        sample.contains(r#""target":"/r/fine","headers":{"Connection":"close"},"args":{"page":"1"}"#)
            && sample.contains("/r/also"),
        "{sample}"
    );
    // What the gateway itself answers was not taken by the backend.
    let cors: Set<'_> = ("cors", "cors", &[("allowed_origins", "https://good"), ("allowed_methods", "GET")]);
    let question = "OPTIONS /r/fine\nOrigin: https://good\nAccess-Control-Request-Method: GET";
    assert_eq!(learned(on, &[cors], &[question])?, (0, String::new()));
    assert_eq!(learned(&[("origins", "a.example")], &[], &asks)?, (0, String::new()));
    Ok(())
}
