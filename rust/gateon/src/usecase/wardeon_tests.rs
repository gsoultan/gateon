// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A hub that is told of events and has addresses blocked.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use beerus::{Ctx, Error, Result};
use gateon_proto::v1;
use gateon_proto::wardeon::{
    ActionKind, ActionOutcome, Event, HostAction, PushRequest, Severity, TakeActionsRequest, TakeActionsResponse,
};
use kinetio::time::{sleep, timeout};
use kinetio_http::json::to_string;
use kinetio_http::protobuf::Message;

use super::control::Control;
use super::hub_blocks::HubInlet;
use super::object_tests::{service, started_in};
use super::rule_tests::on_each_database;
use super::threat_tests::{finding, of_backend, see};
use super::trail::Note;
use super::wardeon::{HubCounts, HubOutlet};
use crate::config::Env;
use crate::data::Block;
use crate::domain::network::Network;
use crate::domain::threat::Outcome;
use crate::scratch;

const SOON: Duration = Duration::from_secs(10);

/// What the hub was asked: where, how, and with what.
#[derive(Clone, Debug, Default)]
struct Call {
    head: String,
    body: Vec<u8>,
}

type Calls = Arc<Mutex<Vec<Call>>>;
/// A status and a body; nothing when the question is kept.
type Said = Option<(u16, Vec<u8>)>;

fn hear(reader: &mut BufReader<TcpStream>) -> Option<Call> {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if reader.read_line(&mut head).ok()? == 0 {
            return None;
        }
    }
    let head = head.to_ascii_lowercase();
    let length = head.lines().find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Call { head, body })
}

fn talk(tcp: TcpStream, calls: &Calls, says: &(impl Fn(&Call, usize) -> Said + Send + Sync)) -> Option<()> {
    let (mut out, mut reader) = (tcp.try_clone().ok()?, BufReader::new(tcp));
    while let Some(call) = hear(&mut reader) {
        let mut all = calls.lock().unwrap_or_else(PoisonError::into_inner);
        let said = says(&call, all.len());
        all.push(call);
        drop(all);
        let Some((status, body)) = said else { continue };
        let media = if status == 200 { "application/proto" } else { "application/json" };
        let length = body.len();
        write!(out, "HTTP/1.1 {status} X\r\ncontent-type: {media}\r\ncontent-length: {length}\r\n\r\n").ok()?;
        out.write_all(&body).ok()?;
    }
    None
}

/// A hub that says so to each question, given how many came before.
fn a_hub(says: impl Fn(&Call, usize) -> Said + Send + Sync + 'static) -> Result<(SocketAddr, Calls)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let (addr, calls, says) = (listener.local_addr()?, Calls::default(), Arc::new(says));
    let heard = calls.clone();
    thread::spawn(move || {
        for tcp in listener.incoming().map_while(|tcp| tcp.ok()) {
            let (heard, says) = (heard.clone(), says.clone());
            thread::spawn(move || talk(tcp, &heard, &*says));
        }
    });
    Ok((addr, calls))
}

fn heard(calls: &Calls) -> Vec<Call> {
    calls.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

fn pushed(call: &Call) -> Result<PushRequest> {
    PushRequest::decode(&call.body).map_err(|e| Error::internal_msg(format!("{e:?}")))
}

fn refusal(code: &str) -> Said {
    Some((400, format!(r#"{{"code":"{code}","message":"secret words"}}"#).into_bytes()))
}

/// Has the gateway use the hub at `addr`, or none.
fn use_hub(control: &Control, addr: Option<SocketAddr>, token: &str) -> Result<()> {
    let hub = v1::WardeonConfig {
        enabled: addr.is_some(),
        url: addr.map(|addr| format!("http://{addr}/")).unwrap_or_default(),
        token: token.into(),
        sender: "edge-1".into(),
        may_block: !token.is_empty(),
    };
    let config = v1::GlobalConfig::clone(&control.config());
    let audit = v1::AuditConfig { enabled: true, ..config.audit.clone().unwrap_or_default() };
    let update = v1::GlobalConfig { wardeon: Some(hub), audit: Some(audit), ..config };
    let note = Note {
        who: "ann".into(),
        ip: IpAddr::from([192, 0, 2, 1]),
        action: "update",
        resource: "global_config",
        details: String::new(),
    };
    control.save_settings(update, true, note)
}

fn attacked(control: &Control, clients: std::ops::Range<u8>) -> Result<()> {
    clients.for_each(|one| see(control, finding("waf_blocked", Outcome::Blocked), [203, 0, 113, one], "r"));
    control.tend_threats()
}

/// Sends until `is_done`.
async fn send_until(control: &Control, outlet: &mut HubOutlet, is_done: impl Fn() -> bool) -> Result<()> {
    let all = async {
        while !is_done() {
            control.send_to_hub(outlet).await;
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(SOON, all).await.map_err(Error::internal)
}

fn value<'a>(event: &'a Event, name: &str) -> Option<&'a str> {
    event.fields.iter().find(|field| field.name == name).map(|field| field.value.as_str())
}

#[test]
fn a_hub_is_told_of_findings_and_incidents_together() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, |_| ())?;
    let (addr, calls) = a_hub(|_, _| Some((200, Vec::new())))?;
    attacked(&control, 1..2)?;
    assert_eq!(control.hub_telling().counts, HubCounts::default(), "there was no hub to tell");
    use_hub(&control, Some(addr), "key")?;
    see(&control, of_backend(), [203, 0, 113, 9], "r");
    for kind in ["waf_blocked", "rate_limit", "bot_detected", "honeypot_triggered"] {
        (0..6).for_each(|_| see(&control, finding(kind, Outcome::Blocked), [203, 0, 113, 8], "r"));
    }
    control.tend_threats()?;
    let waiting = control.hub_telling().waiting;
    assert!(waiting > 5, "{waiting}");
    kinetio::block_on(async {
        let mut outlet = HubOutlet::default();
        control.send_to_hub(&mut outlet).await;
        assert!(heard(&calls).is_empty(), "others may come to go with them");
        send_until(&control, &mut outlet, || control.hub_telling().waiting == 0).await
    })?;
    let calls = heard(&calls);
    let [call] = calls.as_slice() else { return Err(Error::internal_msg(format!("{} calls", calls.len()))) };
    assert!(call.head.starts_with("post /wardeon.v1.ingestservice/push http/1.1\r\n"), "{}", call.head);
    for header in ["content-type: application/proto", "connect-protocol-version: 1", "authorization: bearer key"] {
        assert!(call.head.contains(header), "{}", call.head);
    }
    let sent = pushed(call)?;
    assert_eq!((sent.sender.as_str(), sent.events.len()), ("edge-1", waiting));
    let of = |client: &str, kind: &str| {
        let is = |event: &&Event| value(event, "source.ip") == Some(client) && value(event, "rule.name") == Some(kind);
        sent.events.iter().find(is).cloned().unwrap_or_default()
    };
    let event = of("203.0.113.8", "waf_blocked");
    assert_eq!((event.source.as_str(), event.severity), ("gateon.waf", Severity::High));
    assert_eq!((value(&event, "gateon.held_against_source"), value(&event, "event.action")), (Some("true"), Some("blocked")));
    assert_eq!((value(&event, "threat.technique.id"), value(&event, "http.request.method")), (Some("T1190"), Some("GET")));
    assert!(event.time_unix_nanos > 1_700_000_000_000_000_000);
    assert!(value(&event, "url.original").is_some_and(|url| !url.contains("s3cr3t")), "{event:?}");
    assert_eq!(value(&of("203.0.113.9", "waf_blocked"), "gateon.held_against_source"), Some("false"));
    let incident = sent.events.iter().find(|event| event.source == "gateon.correlation").cloned().unwrap_or_default();
    assert_eq!(value(&incident, "source.ip"), Some("203.0.113.8"));
    assert!(incident.message.contains("belong together"), "{incident:?}");
    let telling = control.hub_telling();
    let all = u64::try_from(waiting).unwrap_or(0);
    assert_eq!(telling.counts, HubCounts { queued: all, sent: all, ..HubCounts::default() });
    assert!(telling.course.trouble.is_none() && telling.course.well_at.is_some());
    Ok(())
}

#[test]
fn what_a_hub_does_not_take_waits_and_what_it_refuses_does_not() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, |_| ())?;
    let (addr, calls) = a_hub(|_, n| match n {
        0 => refusal("unavailable"),
        2 => refusal("invalid_argument"),
        _ => Some((200, Vec::new())),
    })?;
    use_hub(&control, Some(addr), "")?;
    attacked(&control, 1..3)?;
    kinetio::block_on(async {
        let mut outlet = HubOutlet::default();
        send_until(&control, &mut outlet, || control.hub_telling().counts.failed == 1).await?;
        let before = control.hub_telling();
        assert!(before.course.trouble.is_some_and(|(why, _)| why.contains("could not be reached")), "{before:?}");
        assert_eq!(before.waiting, 2);
        control.send_to_hub(&mut outlet).await;
        assert_eq!(heard(&calls).len(), 1, "it is not asked again at once");
        // Another token is tried at once.
        use_hub(&control, Some(addr), "key")?;
        control.send_to_hub(&mut outlet).await;
        assert_eq!((control.hub_telling().counts.sent, heard(&calls).len()), (2, 2));
        attacked(&control, 3..5)?;
        send_until(&control, &mut outlet, || control.hub_telling().waiting == 0).await
    })?;
    let counts = HubCounts { queued: 4, sent: 2, refused: 2, failed: 2, left_out: 0 };
    assert_eq!(control.hub_telling().counts, counts);
    let calls = heard(&calls);
    assert!(
        calls.first().zip(calls.get(1)).is_some_and(|(one, two)| one.body == two.body && !one.head.contains("authorization"))
    );
    attacked(&control, 5..6)?;
    use_hub(&control, None, "")?;
    kinetio::block_on(control.send_to_hub(&mut HubOutlet::default()));
    let after = control.hub_telling();
    assert_eq!((after.waiting, after.counts.left_out, after.hub), (0, 1, None));
    Ok(())
}

#[test]
fn too_many_together_are_sent_in_halves() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, |_| ())?;
    let (addr, calls) = a_hub(|call, _| {
        let events = pushed(call).map(|sent| sent.events).unwrap_or_default();
        let is_bad = |event: &Event| value(event, "source.ip") == Some("203.0.113.3");
        let is_too_much = events.len() > 2 || events.iter().any(is_bad);
        if is_too_much { refusal("resource_exhausted") } else { Some((200, Vec::new())) }
    })?;
    use_hub(&control, Some(addr), "")?;
    attacked(&control, 1..9)?;
    control.send_last_to_hub();
    let counts = control.hub_telling().counts;
    assert_eq!((counts.sent, counts.refused, counts.left_out), (7, 1, 0), "{counts:?} {}", heard(&calls).len());
    Ok(())
}

#[test]
fn a_full_queue_leaves_out_and_counts() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, |env| env.events.hub_room = Some(3))?;
    let (addr, _) = a_hub(|_, _| Some((200, Vec::new())))?;
    use_hub(&control, Some(addr), "")?;
    attacked(&control, 1..6)?;
    let telling = control.hub_telling();
    assert_eq!((telling.room, telling.waiting, telling.counts.queued, telling.counts.left_out), (3, 3, 3, 2));
    Ok(())
}

fn block(id: u64, target: &str, seconds: u64) -> HostAction {
    HostAction { id, kind: ActionKind::BlockAddress, target: target.into(), seconds, ..HostAction::default() }
}

fn answer(begin: Vec<HostAction>, end: Vec<u64>) -> Said {
    Some((200, TakeActionsResponse { begin, end }.encode_to_vec()))
}

fn questions(calls: &Calls) -> Vec<TakeActionsRequest> {
    heard(calls).iter().filter_map(|call| TakeActionsRequest::decode(&call.body).ok()).collect()
}

/// Takes from the hub until it was asked so often.
async fn take_until(control: &Arc<Control>, inlet: &mut HubInlet, calls: &Calls, count: usize) -> Result<()> {
    let (ctx, cancel) = Ctx::background().with_cancel();
    let all = async {
        loop {
            control.take_from_hub(inlet, &ctx).await;
            sleep(Duration::from_millis(5)).await;
        }
    };
    let asked = async {
        while heard(calls).len() < count {
            sleep(Duration::from_millis(5)).await;
        }
    };
    let done = timeout(SOON, kinetio::future::select(all, asked)).await.map(drop).map_err(Error::internal);
    cancel.cancel();
    done
}

fn is_barred(control: &Control, ip: &str) -> bool {
    ip.parse().is_ok_and(|ip| control.is_barred(ip, || None))
}

/// What came of each, by its number.
fn outcomes(question: Option<&TakeActionsRequest>) -> Vec<(u64, String)> {
    let all = question.map(|asked| asked.outcomes.as_slice()).unwrap_or_default();
    all.iter().map(|ActionOutcome { id, problem }| (*id, problem.clone())).collect()
}

/// A gateway with things it needs.
fn needy(env: &mut Env) {
    env.trusted_proxies = Network::parse("198.51.100.0/24").into_iter().collect();
    env.never_blocked = Network::parse("192.0.2.9").into_iter().collect();
    env.registries.consul = "http://192.0.2.40:8500".into();
    env.redis.addr = Some("192.0.2.20:6379".into());
}

#[test]
fn a_hub_has_addresses_blocked_and_let_in_again() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, |_| ())?;
    let (addr, calls) = a_hub(|_, n| match n {
        0 => answer(vec![block(7, "203.0.113.7", 600), block(8, "2001:db8::8", 60), block(9, "2001:db8:1::9", 600)], vec![]),
        1 => answer(vec![block(7, "203.0.113.7", 600)], vec![8]),
        _ => None,
    })?;
    use_hub(&control, Some(addr), "key")?;
    kinetio::block_on(take_until(&control, &mut HubInlet::default(), &calls, 3))?;
    assert!(is_barred(&control, "203.0.113.7") && !is_barred(&control, "2001:db8::8"));
    assert!(is_barred(&control, "2001:db8:1::ffff"), "a block is for the whole of a /64");
    let call = heard(&calls).into_iter().next().unwrap_or_default();
    assert!(call.head.starts_with("post /wardeon.v1.responseservice/takeactions "), "{}", call.head);
    assert!(call.head.contains("authorization: bearer key"));
    let asked = questions(&calls);
    assert!(asked.iter().all(|one| one.sender == "edge-1" && one.able == [ActionKind::BlockAddress]));
    assert!(asked.first().is_some_and(|one| one.standing.is_empty() && one.outcomes.is_empty()));
    assert_eq!(outcomes(asked.get(1)), [(7, String::new()), (8, String::new()), (9, String::new())]);
    let standing = |n: usize| {
        let mut ids: Vec<_> = asked.get(n)?.standing.iter().map(|one| one.id).collect();
        ids.sort_unstable();
        Some(ids)
    };
    assert_eq!((standing(1), standing(2)), (Some(vec![7, 8, 9]), Some(vec![7, 9])));
    assert!(asked.get(1).is_some_and(|one| one.standing.iter().any(|one| one.id == 7 && (590..=600).contains(&one.seconds))));
    assert_eq!(outcomes(asked.get(2)), [(7, String::new())], "it stood already");
    let taking = control.hub_taking();
    assert_eq!((taking.is_on, taking.standing, taking.blocked, taking.refused), (true, 2, 3, 0));
    let (trail, _) = control.entries(0, 50, "")?;
    let noted = |action: &str| trail.iter().filter(|entry| to_string(*entry).contains(&format!("\"{action}\""))).count();
    assert_eq!((noted("wardeon_block"), noted("wardeon_unblock")), (3, 1));
    Ok(())
}

#[test]
fn a_hub_does_not_cut_the_gateway_off_from_what_it_needs() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, needy)?;
    control.save_object(service("app", "http://192.0.2.30:8080"), true)?;
    control.save_object(v1::Service { discovery_url: "consul:app".into(), ..service("found", "http://192.0.2.31") }, true)?;
    assert!(control.turn_away("203.0.113.50", "", "", None)?.is_ok());
    let wanted = [
        "198.51.100.7",
        "192.0.2.9",
        "192.0.2.20",
        "192.0.2.30",
        "127.0.0.1",
        "192.0.2.40",
        "203.0.113.50",
        "0.0.0.0",
        "nobody",
        "203.0.113.7",
    ];
    let (addr, calls) = a_hub(move |_, n| match n {
        0 => answer(wanted.iter().zip(1..).map(|(target, id)| block(id, target, 600)).collect(), vec![]),
        _ => None,
    })?;
    use_hub(&control, Some(addr), "key")?;
    kinetio::block_on(take_until(&control, &mut HubInlet::default(), &calls, 2))?;
    let asked = questions(&calls);
    let said = outcomes(asked.get(1));
    let why: Vec<_> = said.iter().map(|(_, why)| why.as_str()).collect();
    let words = [
        "a proxy in front",
        "ALLOWLIST",
        "Redis",
        "service app",
        "its own",
        "a registry",
        "until somebody lifts it",
        "one computer",
    ];
    assert_eq!(why.len(), 10, "{why:?}");
    assert!(words.iter().zip(&why).all(|(word, why)| why.contains(word)), "{why:?}");
    assert_eq!(why.get(8..), Some(["that is no address", ""].as_slice()));
    let taking = control.hub_taking();
    assert_eq!((taking.blocked, taking.refused), (1, 9));
    // What somebody here blocked is not the hub's to lift.
    assert!(is_barred(&control, "203.0.113.50"));
    Ok(())
}

#[test]
fn a_hub_lifts_only_what_it_asked_for() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, |_| ())?;
    let (addr, calls) = a_hub(|_, n| match n {
        0 => answer(vec![block(7, "203.0.113.7", 600)], vec![]),
        1 => answer(vec![], vec![7]),
        _ => None,
    })?;
    use_hub(&control, Some(addr), "key")?;
    kinetio::block_on(async {
        let mut inlet = HubInlet::default();
        control.take_from_hub(&mut inlet, &Ctx::background()).await;
        assert!(is_barred(&control, "203.0.113.7"));
        assert!(control.turn_away("203.0.113.7", "", "", None)?.is_ok());
        take_until(&control, &mut inlet, &calls, 3).await
    })?;
    assert!(is_barred(&control, "203.0.113.7"));
    assert!(questions(&calls).get(2).is_some_and(|asked| asked.standing.is_empty()));
    Ok(())
}

#[test]
fn a_hub_that_may_not_block_is_not_asked_and_a_kept_question_ends() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, |_| ())?;
    let (addr, calls) = a_hub(|_, n| if n == 0 { None } else { refusal("already_exists") })?;
    use_hub(&control, Some(addr), "")?;
    kinetio::block_on(async {
        let mut inlet = HubInlet::default();
        let ctx = Ctx::background();
        let asked = timeout(SOON, control.take_from_hub(&mut inlet, &ctx)).await;
        assert!(asked.is_ok() && heard(&calls).is_empty() && !control.hub_taking().is_on);
        use_hub(&control, Some(addr), "key")?;
        // Nothing is wanted, and the gateway ends.
        let begun = Instant::now();
        let ended = ctx.with_timeout(Duration::from_millis(200));
        let _ = timeout(SOON, control.take_from_hub(&mut inlet, &ended)).await;
        assert!(begun.elapsed() < Duration::from_secs(5) && heard(&calls).len() == 1);
        assert!(control.hub_taking().course.trouble.is_none());
        take_until(&control, &mut inlet, &calls, 2).await?;
        let mut inlet = HubInlet::default();
        control.take_from_hub(&mut inlet, &ctx).await;
        let why = control.hub_taking().course.trouble.map(|(why, _)| why).unwrap_or_default();
        assert!(why.contains("same sender name"), "{why}");
        let before = heard(&calls).len();
        sleep(Duration::from_millis(1_200)).await;
        control.take_from_hub(&mut inlet, &ctx).await;
        assert_eq!(heard(&calls).len(), before, "asking at once changes nothing");
        Ok(())
    })
}

#[test]
fn a_block_gives_way_to_a_longer_one_and_is_known_by_whose_it_is() -> Result<()> {
    on_each_database(|control| {
        let of = |sender: &str, id: &str, ends_at| Block {
            source: "203.0.113.7".into(),
            began_at: 1_000,
            ends_at,
            asked_by: sender.into(),
            asked_as: id.into(),
            ..Block::default()
        };
        let blocks = control.blocks()?;
        let first = of("edge-1", "7", 2_000);
        assert_eq!(blocks.put_unless_longer(&mut first.clone())?, None);
        assert_eq!(blocks.put_unless_longer(&mut of("edge-2", "9", 1_500))?, Some(first.clone()));
        assert_eq!(blocks.put_unless_longer(&mut of("edge-2", "9", 2_000))?, Some(first.clone()));
        let theirs = |name: &str, now| blocks.asked_by(name, now, 10).map(|all| all.len());
        assert_eq!((theirs("edge-1", 1_999)?, theirs("edge-1", 2_000)?, theirs("edge-2", 1_500)?), (1, 0, 0));
        let second = of("edge-2", "9", 3_000);
        assert_eq!(blocks.put_unless_longer(&mut second.clone())?, None);
        assert_eq!((theirs("edge-1", 1_500)?, theirs("edge-2", 1_500)?), (0, 1));
        for other in [first, of("edge-1", "9", 0), of("edge-2", "7", 0)] {
            assert!(!blocks.lift_as_asked(&other, 1_500)?, "{other:?}");
        }
        assert!(blocks.lift_as_asked(&second, 1_500)? && !blocks.lift_as_asked(&second, 1_500)?);
        Ok(())
    })
}
