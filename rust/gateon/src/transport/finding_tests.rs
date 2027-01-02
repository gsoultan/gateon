// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the dashboard gets of what was found, over a real connection.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use beerus::Result;

use super::tests::{ask, gated_with, move_in, set_up, to_its_end};
use crate::config::{Collector, Env, EventEnv};
use crate::data::Archive;
use crate::domain::threat::Outcome;
use crate::scratch;
use crate::usecase::first_run_tests::signed_in;
use crate::usecase::threat_tests::{finding, see};
use crate::usecase::{Fault, Taken};

/// Somebody who watches `path` from now on.
fn watching(addr: SocketAddr, path: &str, caller: &str) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let request = format!("GET {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: {caller}\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes())?;
    let mut head = [0; 2048];
    let read = stream.read(&mut head)?;
    assert!(head.get(..read).is_some_and(|head| head.starts_with(b"HTTP/1.1 200")));
    Ok(stream)
}

#[test]
fn what_was_found_is_listed_opened_and_watched() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    gated_with(move_in(&dir), |addr, control| {
        let signed = [("authorization", caller.as_str())];
        see(control, finding("before", Outcome::Blocked), [11, 0, 0, 1], "r");
        control.tend_threats()?;
        let (mut list, mut all) =
            (watching(addr, "/v1/diag/security-threats/watch", &caller)?, watching(addr, "/v1/watch", &caller)?);
        see(control, finding("waf_blocked", Outcome::Blocked), [11, 0, 0, 2], "r");
        control.tend_threats()?;

        let (status, listed) = ask(addr, "GET /v1/diag/security-threats?search=waf_blocked", &signed, "")?;
        assert!(status == 200 && listed.contains(r#""source":"11.0.0.2""#) && !listed.contains("before"), "{listed}");
        let id = listed.split(r#""id":""#).nth(1).and_then(|rest| rest.split('"').next()).unwrap_or_default();
        let (status, one) = ask(addr, &format!("GET /v1/diag/security-threats/{id}"), &signed, "")?;
        assert!(status == 200 && one.contains(r#""threat":{"#) && one.contains(r#""type":"waf_blocked""#), "{one}");
        assert_eq!(ask(addr, "GET /v1/diag/security-threats/none", &signed, "")?.0, 404);
        assert_eq!(ask(addr, &format!("GET /v1/diag/security-threats/{id}"), &[], "")?.0, 401);

        assert_eq!(ask(addr, "POST /v1/logout", &[signed[0], ("content-type", "application/json")], "{}")?.0, 200);
        let (list, all) = (to_its_end(&mut list)?, to_its_end(&mut all)?);
        for told in [&list, &all] {
            assert!(told.contains(r#""sourceIp":"11.0.0.2""#) && told.contains(r#""type":"waf_blocked""#), "{told}");
            assert!(told.contains(&format!(r#""id":"{id}""#)) && !told.contains("hunter22"), "{told}");
        }
        assert!(!list.contains("11.0.0.1") && all.contains(r#"{"type":"threat","data":{"#), "{list}{all}");
        Ok(())
    })
}

#[test]
fn the_first_page_counts_what_was_found() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    gated_with(move_in(&dir), |addr, control| {
        for client in [1, 1, 2] {
            see(control, finding("waf_blocked", Outcome::Blocked), [11, 0, 0, client], "r");
        }
        control.tend_threats()?;
        let (status, told) = ask(addr, "GET /v1/diag/metrics", &[("authorization", caller.as_str())], "")?;
        let security = told.split(r#""security":"#).nth(1).unwrap_or_default();
        assert!(security.contains(r#""globalThreatScore":210"#), "{told}");
        assert!(status == 200 && security.contains("11.0.0.1") && security.contains("waf_blocked"), "{told}");
        assert!(security.contains(r#""value":3"#) && security.contains(r#""value":2"#), "{security}");
        Ok(())
    })
}

#[test]
fn what_was_learned_is_read_by_who_may_and_forgotten_when_told() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    gated_with(move_in(&dir), |addr, control| {
        let signed = [("authorization", caller.as_str())];
        let own = crate::domain::policy::tests::firewall(&[("schema_learning", "true"), ("corpus_sample_rate", "1")])?;
        let lesson = control.lessons().lesson("shop", Some(&own), (false, None));
        for _ in 0..20 {
            let taken = Taken { route: "shop", method: "GET", path: ("/a", "/a"), query: "n=1" };
            control.learn(&lesson, &taken, std::iter::empty());
        }
        let (drafts, sample) = ("/v1/waf/schema-drafts", "/v1/waf/corpus");
        let (status, text) = ask(addr, &format!("GET {drafts}"), &signed, "")?;
        assert!(status == 200 && text.contains(r#"{"drafts":[{"route":"shop","observed":20,"operations":1,"#), "{text}");
        assert!(text.contains(r#""minSamples":20"#) && text.contains(r#""routesRejected":0,"maxRoutes":64"#), "{text}");
        // Who only looks sees what requests look like, and none of them.
        for line in [format!("GET {sample}"), format!("DELETE {drafts}/shop")] {
            assert_eq!(ask(addr, &line, &signed, "")?.0, 403, "{line}");
        }
        let operator = format!("Bearer {}", signed_in(control, "opal", "operator")?);
        let signed = [("authorization", operator.as_str())];
        let (status, text) = ask(addr, &format!("GET {sample}"), &signed, "")?;
        assert!(status == 200 && text.matches(r#""target":"/a""#).count() == 20, "{text}");
        for line in [format!("GET {drafts}"), format!("GET {sample}"), format!("DELETE {drafts}/shop")] {
            assert_eq!(ask(addr, &line, &[], "")?.0, 401, "{line}");
        }
        assert_eq!(ask(addr, &format!("DELETE {drafts}/other"), &signed, "")?.0, 404);
        assert_eq!(ask(addr, &format!("DELETE {drafts}/shop"), &signed, "")?.0, 204);
        assert!(ask(addr, &format!("GET {drafts}"), &signed, "")?.1.contains(r#""observed":0"#));
        Ok(())
    })
}

#[test]
fn who_switches_second_opinions_on_sees_whether_anybody_gives_them() -> Result<()> {
    for (url, expected) in [
        (None, r#"{"configured":false,"queueCapacity":0,"#),
        (
            Some("https://worker.example"),
            r#"{"configured":true,"worker":"https://worker.example","mode":"record","queueCapacity":256,"#,
        ),
    ] {
        let dir = scratch::Dir::new()?;
        let caller = set_up(&dir)?;
        let home = move_in(&dir);
        let change = |env: &mut crate::config::Env| {
            home(env);
            env.waf.advisor.url = url.map(str::to_owned);
            env.profile = Some("standard".to_owned());
        };
        gated_with(change, |addr, _| {
            let (status, text) = ask(addr, "GET /v1/waf/advisory", &[("authorization", &caller)], "")?;
            assert!(status == 200 && text.contains(expected), "{text}");
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn incidents_and_who_is_trusted_the_least_are_listed() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    let events = EventEnv {
        to: Some(Collector::Web("https://siem.example/in?key=s3cr3t".into())),
        way: "http".into(),
        room: 64,
        ..EventEnv::default()
    };
    let moved = move_in(&dir);
    let change = |env: &mut Env| {
        moved(env);
        env.events = events;
    };
    gated_with(change, |addr, control| {
        let get = |path: &str| ask(addr, &format!("GET {path}"), &[("authorization", caller.as_str())], "");
        for client in [1, 2] {
            (0..3).for_each(|_| see(control, finding("waf_blocked", Outcome::Blocked), [11, 0, 0, client], "r"));
        }
        control.fault([11, 0, 0, 3].into(), Fault::Attack, 30.0);
        control.tend_threats()?;
        let (status, told) = get("/v1/security/incidents?limit=1")?;
        assert!(status == 200 && told.contains(r#""totalSeen":2,"retained":2"#), "{told}");
        assert!(told.contains(r#""signalCount":3"#) && told.contains(r#""techniques":[{"id":"T1190""#), "{told}");
        assert_eq!(told.matches(r#""sourceKey""#).count(), 1);
        let (_, told) = get("/v1/security/reputations")?;
        assert!(told.contains(r#""fingerprint":"11.0.0.3","score":70"#) && told.contains(r#""violationCount":1"#), "{told}");
        assert!(told.contains(r#""history":["attack refused"]"#), "{told}");
        let (_, told) = get("/v1/security/posture")?;
        let siem = told.split(r#""siem":"#).nth(1).unwrap_or_default();
        let shown = r#"{"enabled":true,"endpoint":"https://siem.example/in","format":"json","transport":"http","queueSize":64,"#;
        assert!(siem.starts_with(shown) && siem.contains(r#""enqueued":2"#) && !told.contains("s3cr3t"), "{told}");
        Ok(())
    })
}

#[test]
fn the_files_that_are_watched_are_in_the_report() -> Result<()> {
    let (dir, files) = (scratch::Dir::new()?, scratch::Dir::new()?);
    let caller = set_up(&dir)?;
    let set = |env: &mut Env| {
        move_in(&dir)(env);
        env.threats.watched = vec![files.path().to_owned()];
    };
    gated_with(set, |addr, control| {
        control.look_at_files()?;
        std::fs::write(files.path().join("a"), "one")?;
        control.look_at_files()?;
        let (_, told) = ask(addr, "GET /v1/security/posture", &[("authorization", caller.as_str())], "")?;
        let fim = told.split(r#""fim":"#).nth(1).unwrap_or_default();
        let shown =
            format!(r#"{{"enabled":true,"watchedPaths":["{}"],"baselineFiles":1,"totalDrift":1,"#, files.path().display());
        assert!(fim.starts_with(&shown) && fim.contains(r#"/a","change":"added","detectedAt":""#), "{told}");
        assert!(fim.contains(r#""lastScan":""#) && fim.ends_with("\"}}"), "{told}");
        Ok(())
    })
}

#[test]
fn what_was_archived_is_listed_and_opened() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    gated_with(move_in(&dir), |addr, _| {
        let archive = Archive::of_lines(dir.path().join("security").join("archives"));
        let line = br#"{"id":"a","type":"waf_blocked","source":"11.0.0.1","occurrences":3}"#;
        let name = archive.write("threats_20261011T000000Z_20261011T013000Z", line)?;
        let signed = [("authorization", caller.as_str()), ("content-type", "application/json")];
        let list = "POST /gateon.v1.ApiService/ListSecurityThreatArchives";
        let (status, listed) = ask(addr, list, &signed, "{}")?;
        assert!(status == 200 && listed.contains(&name) && listed.contains(r#""firstAt":"2026-10-11T00:00:00Z""#), "{listed}");
        let open = "POST /gateon.v1.ApiService/GetSecurityThreatArchive";
        let (status, opened) = ask(addr, open, &signed, &format!(r#"{{"filename":"{name}","search":"11.0"}}"#))?;
        assert!(status == 200 && opened.contains(r#""source":"11.0.0.1""#) && opened.contains(r#""totalCount":1"#), "{opened}");
        assert_eq!(ask(addr, open, &signed, r#"{"filename":"../global.json"}"#)?.0, 400);
        for path in [list, open] {
            assert_eq!(ask(addr, path, &[signed[1]], "{}")?.0, 401);
        }
        Ok(())
    })
}
