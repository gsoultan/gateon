// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who is told at once, and what is done then.

use std::sync::Arc;
use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::v1::{AlertDispatcher, AlertPlaybook, AlertingConfig, GlobalConfig, PowConfig};
use kinetio::net::{TcpListener, TcpStream};
use kinetio::time::{sleep, timeout};

use super::alerts::Post;
use super::control::Control;
use super::object_tests::started;
use super::settings_tests::note;
use super::threat_tests::{finding, see};
use super::trail::Note;
use crate::domain::alert::Letter;
use crate::domain::threat::Outcome;
use crate::scratch;

const SOON: Duration = Duration::from_secs(5);

fn to(id: &str, url: &str) -> AlertDispatcher {
    AlertDispatcher { id: id.into(), name: id.into(), r#type: "webhook".into(), webhook_url: url.into(), ..<_>::default() }
}

fn playbook(event: &str, threshold: f64, to: &str, action: &str) -> AlertPlaybook {
    let (event_type, dispatcher_ids, action) = (event.into(), vec![to.to_owned()], action.to_owned());
    AlertPlaybook { name: event.into(), event_type, threshold, dispatcher_ids, action, ..AlertPlaybook::default() }
}

fn save(control: &Control, change: impl FnOnce(&mut GlobalConfig)) -> Result<()> {
    let mut config = control.show_settings(true);
    change(&mut config);
    control.save_settings(config, true, note())
}

/// A gateway that tells `dispatchers` what `playbooks` say.
fn telling(dir: &scratch::Dir, dispatchers: Vec<AlertDispatcher>, playbooks: Vec<AlertPlaybook>) -> Result<Arc<Control>> {
    let control = started(dir)?;
    save(&control, |config| config.alerting = Some(AlertingConfig { enabled: true, dispatchers, playbooks }))?;
    Ok(control)
}

fn is_barred(control: &Control, client: [u8; 4]) -> bool {
    control.is_barred(client.into(), || None)
}

/// What is in the gateway's log.
fn written(control: &Control) -> String {
    control.log_since(&mut 0).join("\n")
}

/// Takes one alert, and says what it was.
async fn take(listener: &TcpListener, status: &str) -> Result<String> {
    let (tcp, _): (TcpStream, _) = timeout(SOON, listener.accept()).await.map_err(Error::internal)??;
    let mut all = String::new();
    while !all.ends_with('}') {
        let (read, piece) = timeout(SOON, tcp.read(Vec::with_capacity(1 << 16))).await.map_err(Error::internal)?;
        if read? == 0 {
            break;
        }
        all.push_str(&String::from_utf8_lossy(&piece));
    }
    let answer = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    tcp.write_all(answer.into_bytes()).await.0?;
    Ok(all)
}

/// Has the alerts sent for as long as `heard` takes.
async fn sending<T>(control: &Arc<Control>, heard: impl Future<Output = Result<T>>) -> Result<T> {
    let control = control.clone();
    let job = kinetio::spawn(async move {
        let mut post = Post::default();
        loop {
            control.send_alerts(&mut post).await;
            sleep(Duration::from_millis(5)).await;
        }
    });
    let heard = heard.await;
    job.abort();
    heard
}

#[test]
fn an_attack_is_told_to_whom_its_playbook_names_and_to_nobody_else() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let url = |path: &str| Ok::<_, Error>(format!("http://{}/{path}", listener.local_addr()?));
        let all = vec![to("a", &url("a")?), to("b", &url("b")?)];
        let books = vec![playbook("wafThreat", 0.5, "a", "notify"), playbook("authFailure", 0.0, "b", "notify")];
        let control = telling(&dir, all, books)?;
        see(&control, finding("honeypot_triggered", Outcome::Detected), [203, 0, 113, 6], "r");
        see(&control, finding("waf_blocked", Outcome::Blocked), [203, 0, 113, 7], "r");
        control.tend_threats()?;
        assert!(!is_barred(&control, [203, 0, 113, 7]), "it only tells");
        let heard = sending(&control, take(&listener, "200 OK")).await?;
        assert!(heard.starts_with("POST /a ") && heard.contains(r#""type":"waf_blocked""#), "{heard}");
        assert!(heard.contains(r#""sourceIp":"203.0.113.7""#) && heard.contains(r#""routeId":"r""#), "{heard}");
        assert!(!heard.contains("s3cr3t") && !heard.contains("hunter22"), "{heard}");
        assert!(control.found.alerts.is_empty(), "the trap is no threat of the firewall's");
        Ok(())
    })
}

#[test]
fn a_playbook_turns_away_whom_something_is_held_against() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = telling(&dir, Vec::new(), vec![playbook("all", 0.7, "", "block")]);
    assert!(control.is_err(), "it names a destination that there is not");
    let book = AlertPlaybook { dispatcher_ids: Vec::new(), ..playbook("all", 0.7, "", "block") };
    let dir = scratch::Dir::new()?;
    let control = telling(&dir, Vec::new(), vec![book])?;
    see(&control, finding("waf_blocked", Outcome::Blocked), [203, 0, 113, 7], "r");
    see(&control, finding("waf_detected", Outcome::Detected), [203, 0, 113, 8], "r");
    see(&control, super::threat_tests::of_backend(), [203, 0, 113, 9], "r");
    see(&control, finding("waf_blocked", Outcome::Blocked), [10, 0, 0, 7], "r");
    let weak = crate::domain::threat::Finding { score: 69.0, ..finding("waf_blocked", Outcome::Blocked) };
    see(&control, weak, [203, 0, 113, 10], "r");
    control.tend_threats()?;
    let clients = [[203, 0, 113, 7], [203, 0, 113, 8], [203, 0, 113, 9], [10, 0, 0, 7], [203, 0, 113, 10]];
    assert_eq!(clients.map(|client| is_barred(&control, client)), [true, false, false, false, false]);
    Ok(())
}

#[test]
fn a_playbook_has_a_client_asked_for_work() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let book = AlertPlaybook { dispatcher_ids: Vec::new(), ..playbook("all", 0.0, "", "challenge") };
    let on = |config: &mut GlobalConfig| {
        config.alerting = Some(AlertingConfig { enabled: true, playbooks: vec![book.clone()], ..<_>::default() });
    };
    assert!(save(&control, on).is_err_and(|e| e.message.contains("security_advanced.pow")));
    save(&control, |config| {
        on(config);
        let pow = PowConfig { enabled: true, score_threshold: 40.0, difficulty: 2, secret: "0123456789abcdef".into() };
        config.security_advanced.get_or_insert_default().pow = Some(pow);
    })?;
    let off = |config: &mut GlobalConfig| config.security_advanced.get_or_insert_default().pow = Some(PowConfig::default());
    assert!(save(&control, off).is_err(), "the playbook would do nothing");
    see(&control, finding("waf_blocked", Outcome::Blocked), [203, 0, 113, 7], "r");
    see(&control, finding("waf_detected", Outcome::Detected), [203, 0, 113, 8], "r");
    control.tend_threats()?;
    let threat = |client: [u8; 4]| control.threat(client.into());
    assert!((40.0..42.0).contains(&threat([203, 0, 113, 7])) && threat([203, 0, 113, 8]) == 0.0);
    assert!(!is_barred(&control, [203, 0, 113, 7]));
    Ok(())
}

#[test]
fn who_switches_the_alerts_off_is_told_of_before() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let control = started(&dir)?;
        let dispatchers = vec![to("a", &format!("http://{}/a", listener.local_addr()?))];
        save(&control, |config| {
            config.waf.get_or_insert_default().enabled = true;
            config.audit.get_or_insert_default().enabled = true;
            config.alerting = Some(AlertingConfig { enabled: true, dispatchers, ..<_>::default() });
        })?;
        assert!(control.found.alerts.is_empty(), "nobody was there to be told that alerts are on");
        save(&control, |config| config.waf.get_or_insert_default().request_body_limit = 9_000)?;
        control.note(Note { action: "login", resource: "auth", ..note() });
        assert!(control.found.alerts.is_empty(), "that is done every day");
        save(&control, |config| {
            config.waf.get_or_insert_default().enabled = false;
            config.alerting = Some(AlertingConfig::default());
            config.audit.get_or_insert_default().enabled = false;
        })?;
        assert_eq!(control.found.alerts.waiting(), (3, 0));
        let heard = sending(&control, async {
            Ok([take(&listener, "200 OK").await?, take(&listener, "200 OK").await?, take(&listener, "200 OK").await?].join("\n"))
        });
        let heard = heard.await?;
        for kind in ["admin_update_audit_config", "admin_update_alerting_config", "admin_update_waf_config"] {
            assert!(heard.contains(kind), "{kind}: {heard}");
        }
        assert!(heard.contains(r#""category":"admin","severity":"critical""#), "{heard}");
        control.note(Note { action: "delete", resource: "user", ..note() });
        assert!(control.found.alerts.is_empty(), "now they are off");
        Ok(())
    })
}

#[test]
fn a_flood_of_attacks_leaves_room_for_what_is_about_the_gateway() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let url = format!("http://{}/a", listener.local_addr()?);
        let control = telling(&dir, vec![to("a", &url)], vec![playbook("all", 0.0, "a", "notify")])?;
        for n in 0..400_u16 {
            let [high, low] = n.to_be_bytes();
            see(&control, finding("waf_blocked", Outcome::Blocked), [203, 0, high, low], "r");
        }
        control.tend_threats()?;
        assert_eq!(control.found.alerts.waiting(), (0, 256));
        control.note(Note { action: "create", resource: "user", ..note() });
        assert_eq!(control.found.alerts.waiting(), (1, 256));
        let first = control.found.alerts.next().ok_or_else(|| Error::internal_msg("none waits"))?;
        assert!(String::from_utf8_lossy(&first.body).contains("admin_create_user"), "it goes first");
        Ok(())
    })
}

#[test]
fn who_does_not_answer_keeps_nobody_waiting() -> Result<()> {
    kinetio::block_on(async {
        let (dir, silent) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let control = started(&dir)?;
        let letter = |at: &TcpListener| {
            let url = format!("http://{}/s3cr3t", at.local_addr()?);
            Ok::<_, Error>(Letter { to: "them".into(), url, body: b"{}".to_vec() })
        };
        for to in [&silent, &silent, &listener, &listener] {
            control.found.alerts.put(letter(to)?);
        }
        control.found.alerts.put(Letter { url: "http://169.254.169.254/latest".into(), ..letter(&silent)? });
        let told = sending(&control, async {
            take(&listener, "500 No").await?;
            take(&listener, "200 OK").await?;
            for _ in 0..1_000 {
                let told = written(&control);
                if told.contains("status 500") && told.contains("metadata service") {
                    return Ok(told);
                }
                sleep(Duration::from_millis(5)).await;
            }
            Err(Error::internal_msg(written(&control)))
        });
        let told = told.await?;
        assert!(told.contains("them") && !told.contains("s3cr3t"), "{told}");
        Ok(())
    })
}
