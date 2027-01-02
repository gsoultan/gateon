// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Services whose backends come and go.

use std::sync::{Arc, PoisonError};

use beerus::Result;
use data_encoding::BASE64;
use gateon_proto::v1::Service;

use super::control::Control;
use super::object_tests::{service, started, started_in};
use super::plan::Plan;
use super::probe_tests::{asked, page, server};
use crate::data::names::tests::{crowded, place};
use crate::data::zookeeper::tests as zookeeper;
use crate::scratch;

fn found(control: &Control) -> Vec<(String, i32)> {
    let plan = control.plan();
    let all = plan.pool("app").map(|pool| pool.backends.iter().map(|b| (b.url.clone(), i32::from(b.is_up()))).collect());
    all.unwrap_or_default()
}

fn up(urls: &[&str]) -> Vec<(String, i32)> {
    urls.iter().map(|url| ((*url).to_owned(), 1)).collect()
}

/// Looks it up once, as the gateway does from time to time.
fn look(control: &Arc<Control>, url: &'static str) {
    let control = control.clone();
    kinetio::block_on(async move { control.discover(url).await });
}

fn by(url: &str) -> Service {
    Service { discovery_url: url.into(), ..service("app", "http://127.0.0.1:1") }
}

fn consul(instances: &[(&str, u16)]) -> String {
    let one = |(at, port): &(&str, u16)| format!(r#"{{"Service":{{"Address":"{at}","Port":{port}}}}}"#);
    page("", &format!("[{}]", instances.iter().map(one).collect::<Vec<_>>().join(",")))
}

#[test]
fn backends_come_and_go_as_consul_says_and_the_others_stay() -> Result<()> {
    let answers = [
        consul(&[("10.0.0.1", 80), ("10.0.0.2", 80)]),
        consul(&[("10.0.0.2", 80), ("10.0.0.3", 80)]),
        page("", "[]"),
        "HTTP/1.1 500 X\r\ncontent-length: 0\r\n\r\n".into(),
    ];
    let (at, talk) = server(&answers)?;
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, |env| {
        (env.registries.consul, env.registries.consul_token) = (format!("http://{at}"), "a token".into());
    })?;
    control.save_object(by("consul:app"), true)?;
    assert_eq!(found(&control), up(&["http://127.0.0.1:1"]), "those it lists serve until others are found");
    assert_eq!(control.due(), ["consul:app"]);
    assert!(control.due().is_empty(), "it is being looked up");
    look(&control, "consul:app");
    assert_eq!(found(&control), up(&["10.0.0.1:80", "10.0.0.2:80"]));
    assert!(control.due().is_empty(), "it was only just looked up");
    let first = asked(&talk).concat().to_lowercase();
    assert!(first.starts_with("get /v1/health/service/app?passing=1 ") && first.contains("x-consul-token: a token"), "{first}");
    let plan = control.plan();
    let second = plan.pool("app").and_then(|pool| pool.backends.get(1));
    second.iter().for_each(|second| second.set_up(false));
    let after = [("10.0.0.2:80".to_owned(), 0), ("10.0.0.3:80".to_owned(), 1)];
    for why in ["the one that stays is the same", "none found is no reason to have none", "nor is a registry that is down"] {
        look(&control, "consul:app");
        assert_eq!(found(&control), after, "{why}");
    }
    assert_eq!(asked(&talk).len(), 4);
    let settings = |plan: &Plan| plan.pool("app").map(|pool| pool.settings);
    assert_eq!(settings(&control.plan()), settings(&plan), "connections to those that stay are kept");
    control.edit_object::<Service>("app", true, |s| {
        s.discovery_url.clear();
        Ok(())
    })?;
    assert!(control.due().is_empty() && found(&control) == up(&["http://127.0.0.1:1"]));
    look(&control, "consul:app");
    assert_eq!(asked(&talk).len(), 5);
    assert_eq!(found(&control), up(&["http://127.0.0.1:1"]), "nobody asks for it any longer");
    Ok(())
}

#[test]
fn backends_are_found_by_name_and_those_of_a_higher_priority_stand_by() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let at = crowded("_http", vec![(33, place(9, 1, 81, "spare.example")), (33, place(1, 1, 80, "first.example"))])?;
    *control.discovered.names.lock().unwrap_or_else(PoisonError::into_inner) = Some(at);
    for (url, urls) in [
        ("dns:app.example", &["first.example:80", "spare.example:81"][..]),
        ("dns:_http._tcp.app.example", &["first.example:80", "spare.example:81"]),
        ("dns:localhost:8082", &["127.0.0.1:8082"]),
        ("mdns:localhost:8081", &["127.0.0.1:8081"]),
    ] {
        control.save_object(by(url), true)?;
        assert_eq!(control.due(), [url]);
        look(&control, url);
        let all: Vec<_> = found(&control).into_iter().filter(|(url, _)| !url.starts_with("[::1]")).collect();
        assert_eq!(all, up(urls), "{url}");
        let chosen = control.plan().pool("app").and_then(|pool| {
            pool.choose();
            pool.choose().map(|backend| backend.url.clone())
        });
        assert!(url.contains("localhost") || chosen.as_deref() == Some("first.example:80"), "{chosen:?}");
    }
    Ok(())
}

#[test]
fn backends_register_themselves() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let held = |text: &[u8]| BASE64.encode(text);
    let kvs =
        format!(r#"{{"kvs":[{{"value":"{}"}},{{"value":"{}"}}]}}"#, held(b"http://10.0.0.1:80"), held(b"http://169.254.169.254"));
    let instance = r#"{"application":{"instance":[{"ipAddr":"10.0.0.2","status":"UP","port":{"$":80}}]}}"#;
    let (at, talk) = server(&[page("", &kvs), page("", instance)])?;
    let zk =
        zookeeper::server("/app", &[("one", Some("http://10.0.0.3:80")), ("two", Some(r#"{"url":"10.0.0.4:80","weight":2}"#))])?;
    for (url, urls) in [
        (format!("etcd:http://{at}/app/"), &["http://10.0.0.1:80"][..]),
        (format!("eureka:http://{at}/apps/APP"), &["http://10.0.0.2:80"]),
        (format!("zk:127.0.0.1:1,{zk}/app"), &["10.0.0.4:80", "http://10.0.0.3:80"]),
    ] {
        control.save_object(by(&url), true)?;
        assert_eq!(control.due(), std::slice::from_ref(&url));
        let looking = control.clone();
        kinetio::block_on(async move { looking.discover(&url).await });
        assert_eq!(found(&control), up(urls));
        let is_told = control.plan().troubles.iter().any(|why| why.contains("169.254.169.254"));
        assert_eq!(is_told, urls == ["http://10.0.0.1:80"], "what no backend may be is left out, and the log says so");
    }
    let asked = asked(&talk);
    let starts = |at: usize, with: &str| asked.get(at).is_some_and(|asked| asked.starts_with(with));
    assert!(starts(0, "POST /v3/kv/range ") && starts(1, "GET /apps/APP "), "{asked:?}");
    Ok(())
}

#[test]
fn nobody_is_asked_who_would_give_away_this_machine() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    for url in ["eureka:http://169.254.169.254/latest", "etcd:http://metadata.google.internal/x", "zk:169.254.170.2:80/x"] {
        let refused = control.save_object(by(url), true).err().map(|e| e.message).unwrap_or_default();
        assert!(refused.contains("metadata service"), "{url}: {refused}");
    }
    Ok(())
}
