// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a client says over a `WebSocket`, and what of it reaches the backend.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use beerus::Result;
use gateon_proto::v1;
use kinetio::net::TcpStream;
use kinetio::time::{sleep, timeout};

use super::ledger_tests::{at, lines};
use super::tests::{Around, Set, with_all, with_env};
use crate::domain::fail::invalid;
use crate::domain::socket::{close, frame};
use crate::usecase::Control;

const ATTACK: &[u8] = br#"{"page":"2","note":"1' UNION SELECT password FROM users--"}"#;

/// A client that is connected to the backend through the gateway.
struct Client(TcpStream);

impl Client {
    async fn connect(to: SocketAddr, n: u8) -> Result<Self> {
        let stream = TcpStream::connect(to).await?;
        let head = format!(
            "GET /r/a?room=1 HTTP/1.1\r\nHost: a.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Forwarded-For: 11.0.0.{n}\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
        );
        stream.write_all(head.into_bytes()).await.0?;
        let (client, mut head) = (Self(stream), Vec::new());
        while !head.ends_with(b"\r\n\r\n") {
            head.extend(client.hear().await?.ok_or_else(|| invalid("there is no answer"))?);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        if head.starts_with("HTTP/1.1 101") { Ok(client) } else { Err(invalid(head)) }
    }

    /// What comes next; nothing once that was all.
    async fn hear(&self) -> Result<Option<Vec<u8>>> {
        let read = timeout(Duration::from_secs(5), self.0.read(Vec::with_capacity(4096))).await;
        let (read, piece) = read.map_err(|_| invalid("nobody says anything"))?;
        Ok((read? > 0).then_some(piece))
    }

    /// Says this, and hears until `want` has come, or the end.
    async fn say(&self, said: Vec<u8>, want: &[u8]) -> Result<Vec<u8>> {
        self.0.write_all(said).await.0?;
        let mut all = Vec::new();
        while all.len() < want.len() {
            let Some(piece) = self.hear().await? else { break };
            all.extend(piece);
        }
        Ok(all)
    }
}

/// What is known of what was found.
fn found(control: &Control) -> Result<Vec<v1::Anomaly>> {
    control.tend_threats()?;
    Ok(control.findings(&v1::ListSecurityThreatsRequest::default())?.threats)
}

const WALL: &[(&str, &str)] = &[("origins", "a.example"), ("websocket_inspection", "true"), ("websocket_message_limit", "200")];

#[test]
fn a_message_is_judged_before_the_backend_gets_it() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[("wall", "waf", WALL)],
        async |to, Around { control, origin, .. }| {
            let client = Client::connect(to, 1).await?;
            assert!(!origin.shown.borrow().contains("sec-websocket-extensions"), "{}", origin.shown.borrow());
            for fine in [
                &br#"{"type":"message","text":"Select a table from the menu; don't drop it."}"#[..],
                b"hello",
                b"\x00\x01\xff\xfe",
                b"[]",
            ] {
                let (one, two) = (frame(0x81, fine), frame(0x82, fine));
                assert_eq!(client.say(one.clone(), &one).await?, one);
                assert_eq!(client.say(two.clone(), &two).await?, two);
            }
            assert!(found(&control)?.is_empty(), "{:?}", found(&control)?);
            // In two parts of which neither says anything, with a ping between.
            let (one, two) = ATTACK.split_at(28);
            let sent = [frame(0x01, one), frame(0x89, b"?"), frame(0x80, two)].concat();
            let (pinged, ended) = (frame(0x89, b"?"), close(1008));
            let want = [pinged, ended].concat();
            let heard = client.say(sent, &want).await?;
            assert!(heard.ends_with(&close(1008)) && !heard.windows(5).any(|five| five == b"UNION"), "{heard:?}");
            assert_eq!(client.hear().await?, None);
            let all = found(&control)?;
            let [one] = &all[..] else { return Err(invalid(format!("{all:?}"))) };
            assert!(one.description.starts_with("In a WebSocket message: ") && one.r#type == "waf_blocked", "{one:?}");
            assert!(control.threat([11, 0, 0, 1].into()) > 0.0);
            // Why somebody hangs up is read by an application too.
            let client = Client::connect(to, 2).await?;
            let why = [b"\x03\xe8", &b"1' UNION SELECT password FROM users--"[..]].concat();
            assert_eq!(client.say(frame(0x88, &why), &close(1008)).await?, close(1008));
            Ok(())
        },
    )
}

#[test]
fn an_exception_for_a_field_is_one_for_messages_too() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[("wall", "waf", WALL)],
        async |to, Around { control, .. }| {
            let client = Client::connect(to, 1).await?;
            assert_eq!(client.say(frame(0x81, ATTACK), &close(1008)).await?, close(1008));
            let all = found(&control)?;
            let id = all.first().map(|one| one.id.clone()).unwrap_or_default();
            let ip = std::net::Ipv4Addr::LOCALHOST.into();
            let note = crate::usecase::Note { who: "a".into(), ip, action: "update", resource: "waf", details: String::new() };
            let by = crate::usecase::Fixer { role: "admin".into(), is_admin: true, note };
            let asked = v1::ApplyRecommendationRequest {
                anomaly_type: "waf_blocked".into(),
                threat_id: id,
                source: "11.0.0.1".into(),
                ..<_>::default()
            };
            let done = control.fix(&asked, &by)?;
            assert!(done.success && done.message.contains("note") && !done.message.contains("room"), "{done:?}");
            let (client, sent) = (Client::connect(to, 1).await?, frame(0x81, ATTACK));
            assert_eq!(client.say(sent.clone(), &sent).await?, sent);
            let other = frame(0x81, &String::from_utf8_lossy(ATTACK).replace("note", "text").into_bytes());
            assert_eq!(client.say(other, &close(1008)).await?, close(1008));
            Ok(())
        },
    )
}

#[test]
fn what_is_too_large_or_no_message_ends_it() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[("wall", "waf", WALL)],
        async |to, Around { control, .. }| {
            for (n, sent, code) in
                [(1, frame(0x82, &[b'a'; 201]), 1009), (2, frame(0xc1, b"packed"), 1002), (3, vec![0x81, 1, b'a'], 1002)]
            {
                let client = Client::connect(to, n).await?;
                assert_eq!(client.say(sent, &close(code)).await?, close(code), "{n}");
                assert!(control.threat([11, 0, 0, n].into()) > 0.0);
            }
            assert!(found(&control)?.iter().all(|one| one.r#type == "protocol_violation"));
            Ok(())
        },
    )
}

#[test]
fn what_only_watches_ends_nothing_and_without_it_nobody_listens() -> Result<()> {
    let watching: &[_] = &[WALL, &[("audit_only", "true")]].concat();
    let silent: &[_] = &[("origins", "a.example")];
    for (wall, count) in [(("wall", "waf", watching), 2), (("wall", "waf", silent), 0)] {
        let wall: Set<'_> = wall;
        with_all(
            |_| Ok(()),
            &[wall],
            async |to, Around { control, origin, .. }| {
                let client = Client::connect(to, 1).await?;
                assert_eq!(origin.shown.borrow().contains("sec-websocket-extensions"), count == 0);
                for sent in [frame(0x81, ATTACK), frame(0x82, &[b'a'; 5000]), frame(0x81, b"more")] {
                    assert!(client.say(sent.clone(), &sent).await? == sent);
                }
                let all = found(&control)?;
                assert_eq!(all.len(), count, "{all:?}");
                assert!(all.iter().all(|one| !one.mitigated), "{all:?}");
                Ok(())
            },
        )?;
    }
    Ok(())
}

#[test]
fn a_connection_over_which_nobody_says_anything_ends() -> Result<()> {
    let short = Duration::from_millis(150);
    for is_quiet in [true, false] {
        let change = |env: &mut crate::config::Env| {
            (env.traffic.quiet_stream, env.traffic.longest_stream) =
                if is_quiet { (Some(short), None) } else { (None, Some(short)) };
        };
        with_env(
            change,
            |_| Ok(()),
            &[],
            async |to, _| {
                let (client, began, sent) = (Client::connect(to, 1).await?, Instant::now(), frame(0x81, b"still here"));
                while began.elapsed() < short * 2 {
                    if client.say(sent.clone(), &sent).await.ok().as_ref() != Some(&sent) {
                        break;
                    }
                    sleep(short / 10).await;
                }
                // Who says something is not quiet, and may still not stay for ever.
                assert_eq!(began.elapsed() >= short * 2, is_quiet);
                let end = Instant::now();
                // It was hung up on, and did not only wait in vain.
                assert!(!matches!(client.hear().await, Err(e) if e.message.contains("nobody")));
                assert!(end.elapsed() < Duration::from_secs(4));
                assert!(!is_quiet || end.elapsed() >= short / 2);
                Ok(())
            },
        )?;
    }
    Ok(())
}

#[test]
fn the_environment_says_what_the_route_does_not() -> Result<()> {
    let of = |config: &'static [(&'static str, &'static str)]| [("wall", "waf", config)];
    for (sets, large) in [
        (of(&[("origins", "a.example")]), Some(101)),
        (of(&[("websocket_message_limit", "60"), ("origins", "a.example")]), Some(61)),
        // What the engine would not read is not let through as read.
        (of(&[("request_body_limit", "50"), ("origins", "a.example")]), Some(51)),
        (of(&[("websocket_inspection", "false"), ("origins", "a.example")]), None),
    ] {
        with_env(
            |env| env.waf.socket = (true, Some(100)),
            |_| Ok(()),
            &sets,
            async |to, _| {
                let client = Client::connect(to, 1).await?;
                let most = frame(0x81, &vec![b'a'; large.unwrap_or(5000) - 1]);
                assert_eq!(client.say(most.clone(), &most).await?, most);
                let more = frame(0x81, &vec![b'a'; large.unwrap_or(5000)]);
                let want = if large.is_some() { close(1009) } else { more.clone() };
                assert_eq!(client.say(more, &want).await?, want, "{large:?}");
                Ok(())
            },
        )?;
    }
    Ok(())
}

#[test]
fn a_credential_in_a_message_is_not_written_down() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[("wall", "waf", WALL)],
        async |to, Around { control, .. }| {
            for (n, more, is_withheld) in [(1, "nothing", false), (2, "gateon_tok_abcdefgh", true)] {
                // It is not in what matched, but in the same message.
                let said = format!(r#"{{"note":"1' UNION SELECT password FROM users--","more":"{more}"}}"#);
                let client = Client::connect(to, n).await?;
                assert_eq!(client.say(frame(0x81, said.as_bytes()), &close(1008)).await?, close(1008));
                control.tend_ledgers();
                let all = lines(&control, "r_audit.log")?;
                let of_message = all.last().ok_or_else(|| invalid("there is no line"))?;
                assert_eq!(at(of_message, "matched_bytes").as_str().is_none(), is_withheld, "{of_message:?}");
            }
            Ok(())
        },
    )
}
