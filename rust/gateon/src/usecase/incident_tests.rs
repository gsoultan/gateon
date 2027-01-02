// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What belongs together, and who is told of it.

use std::sync::Arc;
use std::time::Duration;

use beerus::{Error, Result};
use kinetio::net::{TcpListener, TcpStream};
use kinetio::time::{sleep, timeout};

use super::control::Control;
use super::incidents::{Outlet, Sent};
use super::object_tests::{started, started_in};
use super::threat_tests::{finding, see};
use crate::config::{Collector, EventEnv};
use crate::domain::event::Format;
use crate::domain::syslog::Receiver;
use crate::domain::threat::Outcome;
use crate::scratch;

const SOON: Duration = Duration::from_secs(5);

/// A gateway that sends its events to a collector at `to`.
fn telling(dir: &scratch::Dir, to: Collector, change: impl FnOnce(&mut EventEnv)) -> Result<Arc<Control>> {
    started_in(dir, |env| {
        env.events = EventEnv { to: Some(to), ..EventEnv::default() };
        env.traces.node = Some("gw-1".to_owned());
        change(&mut env.events);
    })
}

/// A client is refused so often for one thing.
fn refuse(control: &Control, client: [u8; 4], times: usize) -> Result<()> {
    (0..times).for_each(|_| see(control, finding("waf_blocked", Outcome::Blocked), client, "r"));
    control.tend_threats()
}

async fn called(listener: &TcpListener) -> Result<TcpStream> {
    let called = timeout(SOON, listener.accept()).await;
    Ok(called.map_err(|_| Error::internal_msg("nobody calls"))??.0)
}

/// Hears until `end` is there.
async fn hear(tcp: &TcpStream, end: &str) -> Result<String> {
    let mut all = String::new();
    while !all.contains(end) {
        let (read, heard) = timeout(SOON, tcp.read(Vec::with_capacity(1 << 16))).await.map_err(Error::internal)?;
        if read? == 0 {
            break;
        }
        all.push_str(&String::from_utf8(heard).map_err(Error::internal)?);
    }
    Ok(all)
}

fn sent(control: &Control) -> Sent {
    control.sent_events().map(|(_, sent)| sent).unwrap_or_default()
}

#[test]
fn a_client_that_is_refused_again_and_again_is_one_incident() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    refuse(&control, [203, 0, 113, 7], 2)?;
    // What nobody acted on, and what the backend did, is held against nobody.
    for _ in 0..3 {
        see(&control, finding("waf_detected", Outcome::Detected), [203, 0, 113, 8], "r");
        let of_backend = super::threat_tests::of_backend();
        see(&control, of_backend, [203, 0, 113, 9], "r");
    }
    control.tend_threats()?;
    assert_eq!(control.incidents(9).1, 0);
    see(&control, finding("honeypot_triggered", Outcome::Detected), [203, 0, 113, 7], "other");
    control.tend_threats()?;
    let (all, seen, kept) = control.incidents(9);
    let one = all.first().ok_or_else(|| Error::internal_msg("there is none"))?;
    assert_eq!((all.len(), seen, kept), (1, 1, 1));
    assert_eq!((one.who.as_str(), one.client.as_str(), one.count, one.severity), ("203.0.113.7", "203.0.113.7", 3, "high"));
    assert_eq!(one.kinds, ["honeypot_triggered", "waf_blocked"]);
    assert!(!one.print.is_empty() && one.first <= one.last);
    refuse(&control, [203, 0, 113, 10], 3)?;
    let (all, seen, _) = control.incidents(1);
    assert!(all.len() == 1 && seen == 2 && all.iter().all(|one| one.client == "203.0.113.10"), "the newest is first");
    Ok(())
}

#[test]
fn a_collector_of_lines_hears_of_findings_and_incidents() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let to = Receiver::parse(&format!("tcp://{}", listener.local_addr()?))?;
        let control = telling(&dir, Collector::Lines(to), |events| {
            (events.format, events.has_findings) = (Format::Syslog, true);
        })?;
        refuse(&control, [203, 0, 113, 7], 3)?;
        control.send_events(&mut Outlet::default()).await;
        let heard = hear(&called(&listener).await?, "incident_id").await?;
        let lines: Vec<&str> = heard.lines().collect();
        let [finding, incident] = *lines.as_slice() else { return Err(Error::internal_msg(heard)) };
        assert!(finding.starts_with("<131>1 20") && finding.contains(" gw-1 gateon - threat [gateon@0 "), "{finding}");
        assert!(finding.contains("waf_blocked") && finding.contains(r#" count="3""#), "{finding}");
        assert!(!heard.contains("s3cr3t") && !heard.contains("hunter22"), "{heard}");
        assert!(incident.contains(" incident [") && incident.contains(r#" signal_count="3""#), "{incident}");
        assert_eq!(sent(&control), Sent { queued: 2, sent: 2, left_out: 0, failed: 0 });
        Ok(())
    })
}

/// Takes one request and answers it with `status`.
async fn take(tcp: &TcpStream, status: &str) -> Result<String> {
    let asked = hear(tcp, "}}\n").await?;
    let answer = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").into_bytes();
    tcp.write_all(answer).await.0?;
    Ok(asked)
}

#[test]
fn a_collector_that_is_busy_is_asked_again_and_one_that_refuses_is_not() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let url = format!("http://{}/in", listener.local_addr()?);
        let control = telling(&dir, Collector::Web(url), |events| events.token = Some("t0k".into()))?;
        refuse(&control, [203, 0, 113, 7], 3)?;
        refuse(&control, [203, 0, 113, 8], 3)?;
        let (told, heard) = (control.clone(), async {
            let tcp = called(&listener).await?;
            let busy = take(&tcp, "503 Busy").await?;
            let again = take(&tcp, "204 No Content").await?;
            let other = take(&tcp, "400 Bad Request").await?;
            Ok::<_, Error>([busy, again, other])
        });
        let sending = kinetio::spawn(async move {
            let mut outlet = Outlet::default();
            while sent(&told).failed < 2 {
                told.send_events(&mut outlet).await;
                sleep(Duration::from_millis(5)).await;
            }
        });
        let [busy, again, other] = heard.await?;
        timeout(SOON, sending).await.map_err(Error::internal)?.map_err(|_| Error::internal_msg("it failed"))?;
        assert!(busy.starts_with("POST /in HTTP/1.1\r\n") && busy.contains("Bearer t0k") && busy.contains("application/json"));
        assert!(busy.contains("203.0.113.7") && again.contains("203.0.113.7") && other.contains("203.0.113.8"));
        assert_eq!(sent(&control), Sent { queued: 2, sent: 1, left_out: 0, failed: 2 });
        // Neither waits any more.
        control.send_last_events();
        assert_eq!(sent(&control).failed, 2);
        Ok(())
    })
}

#[test]
fn a_collector_that_is_gone_takes_no_more_than_its_room() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let to = Receiver::parse("tcp://127.0.0.1:1")?;
    let control = telling(&dir, Collector::Lines(to), |events| events.room = 2)?;
    for n in 1..=5 {
        refuse(&control, [203, 0, 113, n], 3)?;
    }
    kinetio::block_on(async {
        let mut outlet = Outlet::default();
        control.send_events(&mut outlet).await;
        control.send_events(&mut outlet).await;
    });
    let failed = Sent { queued: 2, sent: 0, left_out: 3, failed: 1 };
    assert_eq!(sent(&control), failed, "it is not tried again at once");
    Ok(())
}
