// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Finding out what is the matter, and saying what a browser would get.

use std::sync::Arc;
use std::time::Duration;

use beerus::Result;
use gateon_proto::v1;
use gateon_proto::v1::entry_point::Protocol;

use super::Control;
use super::first_run_tests::{KEY, env};
use crate::scratch;

fn service(id: &str) -> v1::Service {
    let target = v1::Target { url: "http://10.0.0.1:80".into(), ..v1::Target::default() };
    v1::Service { id: id.into(), name: id.into(), weighted_targets: vec![target], ..Default::default() }
}

fn entrypoint(id: &str, protocol: Protocol, port: u16) -> v1::EntryPoint {
    let (id, address) = (id.to_owned(), format!("127.0.0.1:{port}"));
    v1::EntryPoint { name: id.clone(), id, address, protocols: vec![protocol], ..Default::default() }
}

fn middleware(id: &str, kind: &str, config: &[(&str, &str)]) -> v1::Middleware {
    let config = config.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
    v1::Middleware { id: id.into(), name: format!("{id}!"), r#type: kind.into(), config, ..Default::default() }
}

fn route(id: &str, rule: &str, middlewares: &[&str], entrypoints: &[&str]) -> v1::Route {
    let owned = |list: &[&str]| list.iter().map(|m| (*m).to_owned()).collect();
    v1::Route {
        id: id.into(),
        name: format!("The {id}"),
        rule: rule.into(),
        service_id: "api".into(),
        middlewares: owned(middlewares),
        entrypoints: owned(entrypoints),
        ..v1::Route::default()
    }
}

/// A gateway with a service, two entrypoints and these.
fn gateway(dir: &scratch::Dir, middlewares: Vec<v1::Middleware>, routes: Vec<v1::Route>) -> Result<Arc<Control>> {
    std::fs::write(dir.path().join("global.json"), format!(r#"{{"auth": {{"paseto_secret": "{KEY}"}}}}"#))?;
    let control = Control::open(env(dir.path())?)?;
    control.save_object(service("api"), true)?;
    control.save_object(entrypoint("web", Protocol::TcpProto, 18_080), true)?;
    control.save_object(entrypoint("dns", Protocol::UdpProto, 18_053), true)?;
    middlewares.into_iter().try_for_each(|m| control.save_object(m, true).map(drop))?;
    routes.into_iter().try_for_each(|r| control.save_object(r, true).map(drop))?;
    Ok(control)
}

#[test]
fn a_route_that_lost_what_it_needs_is_a_problem() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let log = || vec![middleware("log", "accesslog", &[])];
    let off = v1::Route { disabled: true, ..route("off", "Path(`/o`)", &[], &[]) };
    let routes = vec![
        route("fine", "Path(`/f`)", &["log"], &["web"]),
        route("far", "Path(`/a`)", &[], &["gone"]),
        route("bare", "Path(`/b`)", &["log"], &[]),
        off,
    ];
    let control = gateway(&dir, log(), vec![])?;
    control.save_object(entrypoint("gone", Protocol::TcpProto, 18_081), true)?;
    routes.into_iter().try_for_each(|r| control.save_object(r, true).map(drop))?;
    assert_eq!(control.study().problems, []);
    assert!(Arc::ptr_eq(&control.study(), &control.study()), "nothing changed, and it was looked through again");

    control.delete_object::<v1::EntryPoint>("gone")?;
    // As an older release or a hand could have left them.
    control.objects.hold(middleware("odd", "inflightreq", &[("amount", "many")]));
    control.objects.hold(v1::Route { service_id: "lost".into(), ..route("bare", "Path(`/b`)", &["odd", "no"], &[]) });
    control.objects.hold(route("open", "Path(`/", &[], &[]));
    let study = control.study();
    let found: Vec<_> = study.problems.iter().map(|p| (p.route.as_str(), p.kind)).collect();
    assert_eq!(found, [("bare", "refuses"), ("far", "matches_nothing"), ("open", "matches_nothing")]);
    let why = study.problems.first().map(|p| p.reason.clone()).unwrap_or_default();
    for part in [r#"service "lost" does not exist"#, r#"inflightreq middleware "odd" cannot do its work: amount"#, r#""no" does"#]
    {
        assert!(why.contains(part), "{part}: {why}");
    }

    let shown = control.diagnostics();
    let web = shown.entrypoints.iter().find(|e| e.id == "web").map(|e| e.routes.clone()).unwrap_or_default();
    let health: Vec<_> = web.iter().map(|r| (r.id.as_str(), r.healthy, r.service_healthy)).collect();
    assert_eq!(health, [("bare", false, false), ("fine", true, true), ("off", false, true), ("open", false, true)]);
    let middlewares = web.first().map(|r| r.middlewares.iter().map(|m| (m.healthy, m.error.is_empty())).collect::<Vec<_>>());
    assert_eq!(middlewares, Some(vec![(false, false), (false, false)]));
    assert!(shown.entrypoints.iter().any(|e| e.id == "dns" && e.routes.is_empty() && e.r#type == "UDP"));
    control.objects.hold(middleware("odd", "inflightreq", &[("amount", "9")]));
    assert!(control.study().broken.is_empty(), "the middleware was put right");
    Ok(())
}

#[test]
fn a_route_behind_one_that_takes_all_of_its_requests_is_found() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let first = v1::Route { priority: 5, ..route("all", "PathPrefix(`/`)", &[], &[]) };
    let ahead = v1::Route { priority: 9, ..route("ahead", "Path(`/x`)", &[], &[]) };
    let routes = vec![
        first,
        ahead,
        route("behind", "Host(`a.test`) && Path(`/y`)", &[], &[]),
        v1::Route { disabled: true, ..route("off", "Path(`/z`)", &[], &[]) },
        v1::Route { r#type: "tcp".into(), ..route("raw", "L4()", &[], &["web"]) },
    ];
    let control = gateway(&dir, vec![], routes)?;
    let study = control.study();
    let hidden: Vec<_> = study.hidden.iter().map(|h| (h.route.as_str(), h.behind.as_str(), h.on.as_str())).collect();
    assert_eq!(hidden, [("behind", "The all", "web")]);
    let shown = control.diagnostics().anomalies;
    let shown: Vec<_> = shown.iter().map(|a| (a.r#type.as_str(), a.source.as_str())).collect();
    assert_eq!(shown, [("shadowed_route", "behind")]);
    // Longer is tried first, so this one is not behind it.
    control.save_object(v1::Route { priority: 0, ..route("all", "PathPrefix(`/`)", &[], &["web"]) }, true)?;
    assert_eq!(control.study().hidden, []);
    Ok(())
}

#[test]
fn what_it_depends_on_is_said_to_work_once_it_did() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = gateway(&dir, vec![], vec![])?;
    let asked = v1::MitigateThreatRequest { source: "203.0.113.7".into(), ..Default::default() };
    assert!(control.block(&asked)?.success);
    let health = || {
        let found = control.diagnostics();
        let list = found.dependencies.iter().map(|d| (d.name.clone(), d.healthy, !d.error.is_empty())).collect::<Vec<_>>();
        (list, found.total_mitigations, found.anomalies.len())
    };
    let want = |internet: bool| {
        let list = vec![("Internet (Cloudflare)".to_owned(), internet, !internet), ("Database".to_owned(), true, false)];
        (list, 1, 1)
    };
    assert_eq!(health(), want(false));
    control.keep_reached(Ok(Duration::from_millis(3)));
    assert_eq!(health(), want(true));
    let system = control.diagnostics().system.unwrap_or_default();
    assert!(system.cloudflare_reachable && system.titan.is_some_and(|t| t.pqc_enabled) && system.goroutines > 0);
    Ok(())
}

fn asked(url: &str, origin: &str, method: &str, headers: &[(&str, &str)]) -> v1::ValidateCORSRequest {
    v1::ValidateCORSRequest {
        url: url.into(),
        origin: origin.into(),
        method: method.into(),
        headers: headers.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
        auth_bearer_token: String::new(),
    }
}

#[test]
fn a_page_is_told_what_it_would_get_and_what_to_change() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let site = [("allowed_origins", "https://app.test"), ("allowed_methods", "GET,PUT"), ("max_age", "60")];
    let middlewares = vec![
        middleware("site", "cors", &site),
        middleware("theirs", "cors", &[("preset", "backend")]),
        middleware("key", "auth", &[("type", "apikey"), ("header", "X-Key"), ("key_0", "0123456789abcdef0123456789abcdef:me")]),
    ];
    let control = gateway(&dir, vec![], vec![])?;
    for m in middlewares {
        let kept = control.save_object(m.clone(), true);
        assert!(kept.is_ok(), "{}: {kept:?}", m.id);
    }
    for one in [
        route("site", "Host(`api.test`) && PathPrefix(`/a b`) && Headers(`X-Env`, `p`)", &["site", "key"], &["web"]),
        route("theirs", "Path(`/theirs`)", &["theirs"], &[]),
        route("none", "Path(`/none`)", &[], &[]),
    ] {
        control.save_object(one, true)?;
    }
    let page = "https://app.test";
    let wants = |method| ("Access-Control-Request-Method", method);
    for (url, origin, method, headers, is_allowed, says) in [
        ("https://API.test/a%20b/c?d=/e", page, "get", vec![("X-Env", "p")], true, "successful"),
        ("https://api.test:18080/a%20b", page, "DELETE", vec![("x-env", "p")], false, "Method \"DELETE\" not allowed"),
        ("https://api.test/a%20b", "https://evil.test", "GET", vec![("x-env", "p")], false, "Origin"),
        ("https://api.test/a%20b", page, "OPTIONS", vec![wants("PUT")], true, "successful"),
        ("https://api.test/a%20b", "", "GET", vec![("x-env", "p")], true, "No Origin header"),
        ("https://api.test/a%20b", page, "GET", vec![], false, "No route takes this URL\n- \"The site\""),
        ("https://x.test/theirs", page, "GET", vec![], true, "leaves CORS to its backend"),
        ("https://x.test/none", page, "GET", vec![], true, "No CORS middleware"),
        ("", page, "GET", vec![], false, "URL is required"),
        ("x.test/none", page, "GET", vec![], false, "missing a protocol"),
        ("ftp://x.test/none", page, "GET", vec![], false, "not the protocol"),
        ("https:///none", page, "GET", vec![], false, "names no host"),
        ("https://x.test/%zz", page, "GET", vec![], false, "names no host and path"),
        ("https://x.test/none", page, "G T", vec![], false, "no HTTP method"),
    ] {
        let answer = control.check_cors(&asked(url, origin, method, &headers));
        assert_eq!(answer.is_allowed, is_allowed, "{url} {origin} {method}: {}", answer.message);
        assert!(answer.message.contains(says), "{url} {origin} {method}: {}", answer.message);
    }
    let first = control.check_cors(&asked("https://api.test/a%20b", page, "OPTIONS", &[wants("PUT")]));
    assert!(first.is_preflight && first.route_id == "site" && first.route_name == "The site");
    assert_eq!(first.response_headers.get("Access-Control-Max-Age").map(String::as_str), Some("60"));
    assert_eq!(first.suggestions, ["Add header: x-env", "Add header: X-Key"]);
    assert_eq!(first.checks.last().map(String::as_str), Some("Max Age: 60 seconds"));
    let mut with_token = asked("https://x.test/none", page, "POST", &[]);
    with_token.auth_bearer_token = "t".into();
    assert!(control.check_cors(&with_token).suggestions.iter().any(|s| s.contains("Content-Type")));
    Ok(())
}

#[test]
fn a_route_that_is_turned_off_has_no_targets() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let off = v1::Route { disabled: true, ..route("off", "Path(`/o`)", &[], &[]) };
    let control = gateway(&dir, vec![], vec![route("on", "Path(`/n`)", &[], &[]), off])?;
    let aims = control.aims();
    let of = |id: &str| aims.get(id).map(|aims| aims.iter().map(|aim| aim.url.as_str()).collect::<Vec<_>>());
    assert_eq!((of("on"), of("off"), of("none")), (Some(vec!["http://10.0.0.1:80"]), Some(vec![]), None));
    Ok(())
}

#[test]
fn a_question_about_traces_is_checked_though_there_are_none() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = gateway(&dir, vec![], vec![])?;
    let period = v1::QueryTracesRequest {
        from: "2026-09-26T00:00:00Z".into(),
        to: "2026-09-27T00:00:00+00:00".into(),
        ..v1::QueryTracesRequest::default()
    };
    assert_eq!(control.traces_of(&period)?.scanned_to, "2026-09-26T00:00:00.000000Z");
    assert!(control.traces_of(&v1::QueryTracesRequest { cursor: "x".into(), ..period }).is_err());
    let code = |name: &str| control.trace_archive(name).err().map(|e| e.code);
    assert_eq!(code("../gateon.db"), Some(beerus::Code::INVALID));
    assert_eq!(code("traces-2026-09-26T14Z.gw-1.ndjson.zst"), Some(beerus::Code::NOT_FOUND));
    let listed =
        |token: &str| control.trace_archives(&v1::ListTraceArchivesRequest { page_token: token.into(), ..Default::default() });
    assert!(listed("x").is_err());
    let status = listed("")?.status.unwrap_or_default();
    assert!(!status.enabled && status.retention_days == 90 && !status.node.is_empty(), "{status:?}");
    Ok(())
}
