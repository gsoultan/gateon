// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Turning people away, and doing what is recommended, on each database.

use std::net::{IpAddr, Ipv4Addr};

use beerus::Result;
use gateon_proto::v1;

use super::accounts::now;
use super::first_run_tests::{KEY, env};
use super::rule_tests::on_each_database;
use super::{Control, Fixer, Note};
use crate::data::{Block, Kind};
use crate::domain::network::Network;
use crate::scratch;

const PRINT: &str = "t13d1516h2_8daaf6152771_b0da82dd1658";

fn block(control: &Control, source: &str, seconds: i32) -> Result<(bool, String)> {
    let asked = v1::MitigateThreatRequest { source: source.into(), duration_seconds: seconds, ..Default::default() };
    control.block(&asked).map(|done| (done.success, done.message))
}

fn lift(control: &Control, source: &str, print: &str) -> Result<bool> {
    let asked = v1::RemoveMitigatedThreatRequest { source: source.into(), ja4plus: print.into(), ..Default::default() };
    control.lift_block(&asked).map(|done| done.success)
}

/// Who is listed under a status, and how many there are.
fn listed(control: &Control, status: &str) -> Result<(Vec<String>, i32)> {
    let asked = v1::ListSecurityThreatsRequest { status: status.into(), ..Default::default() };
    let list = control.findings(&asked)?;
    let mut who: Vec<String> = list.threats.into_iter().map(|t| t.source).collect();
    who.sort();
    Ok((who, list.total_count))
}

#[test]
fn somebody_is_turned_away_until_it_ends_or_is_lifted() -> Result<()> {
    on_each_database(|control| {
        for source in ["203.0.113.7", "2001:db8:1:2:3::5", &format!("{PRINT}|198.51.100.1"), &format!("{PRINT}|203.0.113.1")] {
            assert!(block(control, source, 0)?.0, "{source}");
        }
        let builds = vec![format!("{PRINT}|198.51.100.0/24"), format!("{PRINT}|203.0.113.0/24")];
        let addresses = vec!["2001:db8:1:2::".to_owned(), "203.0.113.7".to_owned()];
        assert_eq!(listed(control, "ip_mitigated")?, (addresses.clone(), 2));
        assert_eq!(listed(control, "userMitigated")?, (builds.clone(), 2));
        assert_eq!(listed(control, "mitigated")?, ([&addresses[..], &builds[..]].concat(), 4));
        assert_eq!(listed(control, "")?, (vec![], 0));
        let page = v1::ListSecurityThreatsRequest { status: "mitigated".into(), limit: 3, offset: 3, ..Default::default() };
        let page = control.findings(&page)?;
        assert_eq!((page.threats.len(), page.total_count), (1, 4));

        // The same again is one block, with the new end.
        assert!(block(control, "::ffff:203.0.113.7", 60)?.0);
        let list = control.findings(&v1::ListSecurityThreatsRequest { status: "ipMitigated".into(), ..Default::default() })?;
        let ends: Vec<bool> = list.threats.iter().map(|t| t.source == "203.0.113.7" && !t.expires_at.is_empty()).collect();
        assert_eq!(ends.iter().filter(|e| **e).count(), 1);
        assert_eq!(list.total_count, 2);

        // One that has ended is none, and its row goes with the next write.
        let ended = Block { source: "192.0.2.1".into(), began_at: 1, ends_at: now(), ..Block::default() };
        control.blocks()?.put(&mut ended.clone())?;
        assert!(listed(control, "mitigated")?.1 == 4 && !lift(control, "192.0.2.1", "")?);

        // A whole fingerprint beside an address is let in on its network, and
        // alone on every one.
        let whole = format!("{PRINT}_ge11cr0200_7e33b58890ac");
        assert!(lift(control, "198.51.100.9", &whole)?);
        assert_eq!(listed(control, "user_mitigated")?.0, builds.get(1..).unwrap_or_default());
        assert!(block(control, &format!("{PRINT}|198.51.100.1"), 0)?.0 && lift(control, &whole, "")?);
        assert_eq!(listed(control, "user_mitigated")?.1, 0);
        // An address is no class: an empty one would be all of them.
        assert!(!lift(control, "", "")? && listed(control, "mitigated")?.1 == 2);
        assert!(lift(control, "2001:db8:1:2:ffff::1", "")? && lift(control, "203.0.113.7", "")?);
        assert!(!lift(control, "203.0.113.7", "")?);
        Ok(())
    })
}

#[test]
fn a_block_set_elsewhere_or_before_the_start_is_in_force() -> Result<()> {
    let ip: IpAddr = Ipv4Addr::new(203, 0, 113, 7).into();
    let is_barred = |control: &Control| control.is_barred(ip, || None);
    on_each_database(|control| {
        let blocks = control.blocks()?;
        let mut block = Block { source: "203.0.113.7".into(), began_at: now(), ends_at: now() + 60, ..Block::default() };
        blocks.put(&mut block)?;
        assert!(!is_barred(control));
        control.tend_blocks()?;
        assert!(is_barred(control));
        block.ends_at = now();
        blocks.put(&mut block.clone())?;
        control.tend_blocks()?;
        assert!(!is_barred(control), "it has ended");
        Ok(())
    })?;
    let dir = scratch::Dir::new()?;
    std::fs::write(dir.path().join("global.json"), format!(r#"{{"auth": {{"paseto_secret": "{KEY}"}}}}"#))?;
    let first = Control::open(env(dir.path())?)?;
    assert!(block(&first, "203.0.113.7", 0)?.0 && is_barred(&first));
    drop(first);
    let again = Control::open(env(dir.path())?)?;
    assert!(is_barred(&again));
    Ok(())
}

#[test]
fn a_build_is_blocked_for_an_hour_whatever_is_asked() -> Result<()> {
    on_each_database(|control| {
        // A build is many people, and everybody's next release is another.
        for (asked, source) in [(0, "198.51.100.1"), (i32::MAX, "203.0.113.1")] {
            let before = now();
            assert!(block(control, &format!("{PRINT}|{source}"), asked)?.0);
            let (held, _) = control.blocks()?.page(Kind::Build, now(), 0, 10)?;
            let latest = held.iter().map(|b| b.ends_at).max().unwrap_or_default();
            assert!((before + 3_600..=now() + 3_600).contains(&latest), "{asked}: {latest}");
        }
        Ok(())
    })
}

#[test]
fn nobody_is_blocked_who_would_be_let_in_anyway() -> Result<()> {
    let dir = scratch::Dir::new()?;
    std::fs::write(dir.path().join("global.json"), format!(r#"{{"auth": {{"paseto_secret": "{KEY}"}}}}"#))?;
    let mut env = env(dir.path())?;
    env.never_blocked.extend(Network::parse("198.51.100.0/24"));
    let control = Control::open(env)?;
    for (source, why) in [
        ("127.0.0.1", "this host itself"),
        ("::1", "this host itself"),
        ("198.51.100.7", "GATEON_MITIGATION_ALLOWLIST"),
        (PRINT, "on one network at a time"),
        ("", "neither an address"),
    ] {
        let (is_done, message) = block(&control, source, 0)?;
        assert!(!is_done && message.contains(why), "{source}: {message}");
    }
    assert_eq!(listed(&control, "mitigated")?.1, 0);
    Ok(())
}

fn by(role: &str) -> Fixer {
    let note = Note {
        who: role.into(),
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        action: "update",
        resource: "global",
        details: String::new(),
    };
    Fixer { role: role.into(), is_admin: role == "admin", note }
}

fn fix(control: &Control, asked: v1::ApplyRecommendationRequest, role: &str) -> Result<(bool, String)> {
    control.fix(&asked, &by(role)).map(|done| (done.success, done.message))
}

fn finding(kind: &str, source: &str) -> v1::ApplyRecommendationRequest {
    v1::ApplyRecommendationRequest { anomaly_type: kind.into(), source: source.into(), ..Default::default() }
}

#[test]
fn a_recommendation_is_carried_out_within_what_the_caller_may_do() -> Result<()> {
    on_each_database(|control| {
        let did = |asked, role: &str| fix(control, asked, role).map(|done| done.0);
        assert!(did(finding("scanner", "203.0.113.7"), "operator")?);
        let list = control.findings(&v1::ListSecurityThreatsRequest { status: "mitigated".into(), ..Default::default() })?;
        assert!(list.threats.iter().all(|t| !t.expires_at.is_empty()) && list.total_count == 1);
        assert!(!did(finding("scanner", ""), "admin")? && !did(finding("made_up", "203.0.113.8"), "admin")?);
        let gone = v1::ApplyRecommendationRequest { threat_id: "x".into(), ..finding("waf_block", "203.0.113.8") };
        assert!(!did(gone, "admin")?);

        assert!(!did(finding("security_vulnerability", ""), "viewer")?);
        control.globals.update(|c| {
            c.waf.get_or_insert_default().audit_only = true;
            c.management.get_or_insert_default().allow_public_management = true;
            Ok(())
        })?;
        assert!(did(finding("security_vulnerability", ""), "admin")?);
        let waf = control.config().waf.clone().unwrap_or_default();
        assert!(waf.enabled && !waf.audit_only);
        let is_open = || control.config().management.as_ref().is_some_and(|m| m.allow_public_management);
        assert!(!did(finding("management_access_violation", ""), "operator")? && is_open());
        assert!(did(finding("management_access_violation", ""), "admin")? && !is_open());
        // There is no GeoIP database here, so a list would do nothing.
        let (is_done, why) = fix(control, finding("geofence_violation", "kp"), "admin")?;
        assert!(!is_done && why.contains("GeoIP database"), "{why}");
        Ok(())
    })
}

fn route(name: &str, rule: &str, service: &str, middlewares: &[&str]) -> v1::Route {
    v1::Route {
        id: name.into(),
        name: name.into(),
        rule: rule.into(),
        service_id: service.into(),
        middlewares: middlewares.iter().map(|m| (*m).to_owned()).collect(),
        ..v1::Route::default()
    }
}

/// Two services and two entrances.
fn furnish(control: &Control) -> Result<()> {
    use v1::entry_point::Protocol;
    for (id, url) in [("api", "http://10.0.0.1:80"), ("web", "http://10.0.0.2:80")] {
        let target = v1::Target { url: url.into(), ..v1::Target::default() };
        let service = v1::Service { id: id.into(), name: id.into(), weighted_targets: vec![target], ..Default::default() };
        control.save_object(service, true)?;
    }
    for (id, protocol, port) in [("main", Protocol::TcpProto, 18_080), ("mail", Protocol::UdpProto, 18_025)] {
        let entrypoint = v1::EntryPoint {
            id: id.into(),
            name: format!("{id} entrance"),
            address: format!("127.0.0.1:{port}"),
            protocols: vec![protocol],
            ..Default::default()
        };
        control.save_object(entrypoint, true)?;
    }
    Ok(())
}

fn add_routes(control: &Control) -> Result<()> {
    let log = v1::Middleware { id: "log".into(), name: "log".into(), r#type: "accesslog".into(), ..Default::default() };
    control.save_object(log, true)?;
    for one in [
        route("a", "Host(`a.example`) && Path(`/a`)", "api", &["log"]),
        route("b", "Host(`a.example`) && Path(`/b`)", "api", &["log"]),
        route("c", "Host(`*.example`) && Path(`/c`)", "web", &[]),
        route("d", "Path(`/d`)", "web", &[]),
    ] {
        control.save_object(one, true)?;
    }
    Ok(())
}

fn unlisted(path: &str, host: &str, entrypoint: &str) -> v1::ApplyRecommendationRequest {
    let who = finding("unlisted_route", "203.0.113.7");
    v1::ApplyRecommendationRequest { request_uri: path.into(), host: host.into(), entrypoint: entrypoint.into(), ..who }
}

#[test]
fn a_request_nobody_took_gets_a_route_that_is_turned_off() -> Result<()> {
    on_each_database(|control| {
        furnish(control)?;
        assert!(!fix(control, unlisted("/new", "", "main"), "admin")?.0, "there is no service to guess yet");
        add_routes(control)?;
        let made = |path: &str, host: &str| -> Result<Option<(String, String, usize, bool)>> {
            let (is_done, why) = fix(control, unlisted(path, host, "main entrance"), "operator")?;
            assert!(is_done, "{why}");
            let routes = control.objects.all::<v1::Route>();
            let route = routes.values().find(|r| r.name.starts_with("unlisted") && r.name.ends_with(path));
            Ok(route.map(|r| (r.rule.clone(), r.service_id.clone(), r.middlewares.len(), r.disabled)))
        };
        let want = |rule: &str, service: &str, n| Some((rule.to_owned(), service.to_owned(), n, true));
        assert_eq!(made("/new", "A.example:8443")?, want("Host(`a.example`) && Path(`/new`)", "api", 1));
        assert_eq!(made("/other", "elsewhere.test")?, want("Host(`elsewhere.test`) && Path(`/other`)", "web", 0));
        assert_eq!(made("/any", "")?, want("Path(`/any`)", "web", 0));
        assert!(!fix(control, unlisted("/new", "a.example", "main"), "admin")?.0, "it has one now");
        Ok(())
    })
}

#[test]
fn a_strangers_words_become_no_rule_of_their_own() -> Result<()> {
    on_each_database(|control| {
        furnish(control)?;
        add_routes(control)?;
        let before = control.objects.all::<v1::Route>().len();
        for (path, host, entrypoint, role) in [
            ("/a", "a.example", "main", "admin"),
            ("/.env", "a.example", "main", "admin"),
            ("/x`) || Path(`/", "a.example", "main", "admin"),
            ("/a/../b", "a.example", "main", "admin"),
            ("/a//b", "a.example", "main", "admin"),
            ("x", "a.example", "main", "admin"),
            ("/x", "a`) || Host(`b", "main", "admin"),
            ("/x", "a.example", "mail", "admin"),
            ("/x", "a.example", "gone", "admin"),
            ("/x", "a.example", "main", "viewer"),
        ] {
            let (is_done, message) = fix(control, unlisted(path, host, entrypoint), role)?;
            assert!(!is_done && message.len() > 20, "{path} {host} {entrypoint} {role}: {message}");
        }
        assert_eq!(control.objects.all::<v1::Route>().len(), before);

        assert!(!fix(control, finding("shadowed_route", "a"), "viewer")?.0);
        assert!(!fix(control, finding("shadowed_route", "gone"), "operator")?.0);
        assert!(fix(control, finding("shadowed_route", "a"), "operator")?.0);
        assert_eq!(control.objects.all::<v1::Route>().get("a").map(|r| r.priority), Some(100));
        Ok(())
    })
}
