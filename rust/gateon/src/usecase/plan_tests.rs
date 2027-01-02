// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the traffic is served by after a change.

use std::sync::Arc;

use beerus::Result;
use gateon_proto::v1::{self, EntryPoint, Route, Service};

use super::object_tests::{middleware, route, service, started};
use super::plan::{Plan, Way};
use super::settings_tests::note;
use crate::domain::rule::Asked;
use crate::scratch;

fn entrypoint(id: &str, port: u16) -> EntryPoint {
    EntryPoint { id: id.into(), name: id.into(), address: format!("127.0.0.1:{port}"), ..EntryPoint::default() }
}

fn chosen<'a>(plan: &'a Plan, entrypoint: &str, path: &str) -> Option<&'a Arc<Way>> {
    let header = |_: &str| None;
    plan.entry(entrypoint)?.choose(&Asked { method: "GET", host: "a", path, header: &header })
}

#[test]
fn a_change_is_in_force_once_it_is_saved_and_backends_outlive_it() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    control.save_object(entrypoint("web", 80), true)?;
    control.save_object(service("s", "http://127.0.0.1:1"), true)?;
    assert!(chosen(&control.plan(), "web", "/r/x").is_none());
    control.save_object(route("r", "s", &[]), true)?;
    let before = control.plan();
    assert!(Arc::ptr_eq(&before, &control.plan()), "nothing is read again without a change");
    let pool = |plan: &Plan| chosen(plan, "web", "/r/x").and_then(|way| way.pool.clone());
    let first = pool(&before).and_then(|pool| pool.backends.first().cloned());
    if let Some(backend) = &first {
        backend.set_up(false);
    }
    control.edit_object::<Service>("s", true, |s| {
        s.load_balancer_policy = "least_conn".into();
        Ok(())
    })?;
    let after = pool(&control.plan()).and_then(|pool| pool.backends.first().cloned());
    assert!(first.zip(after).is_some_and(|(first, after)| Arc::ptr_eq(&first, &after) && !after.is_up()));
    control.edit_object::<Route>("r", true, |r| {
        r.disabled = true;
        Ok(())
    })?;
    assert!(chosen(&control.plan(), "web", "/r/x").is_none());
    Ok(())
}

#[test]
fn a_stream_goes_where_only_addresses_are_judged() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    control.save_object(entrypoint("mail", 2525), true)?;
    let tcp = Service { backend_type: "tcp".into(), ..service("s", "127.0.0.1:25") };
    control.save_object(tcp, true)?;
    control.save_object(middleware("here", "ipfilter", &[("allow_list", "10.0.0.0/8"), ("deny_list", "10.9.0.0/16")]), true)?;
    let stream = |middlewares: &[&str]| Route {
        r#type: "tcp".into(),
        rule: "L4()".into(),
        entrypoints: vec!["mail".into()],
        ..route("r", "s", middlewares)
    };
    control.save_object(stream(&["here"]), true)?;
    let admits = |ip: &str| {
        let way = control.plan().entry("mail").and_then(|entry| entry.stream.clone());
        way.zip(ip.parse().ok()).is_some_and(|(way, ip)| way.admits(ip))
    };
    assert!(admits("10.1.2.3") && admits("::ffff:10.1.2.3") && !admits("10.9.0.1") && !admits("192.0.2.1"));
    Ok(())
}

#[test]
fn a_new_certificate_is_shown_to_the_backends_too() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    control.save_object(service("app", "https://app.example:443"), true)?;
    let settings = || control.plan().pool("app").map(|pool| pool.settings);
    let before = settings();
    control.save_object(service("other", "http://other.example:80"), true)?;
    assert_eq!(settings(), before, "another service is none of its business");
    control.keep_if_new("certs/managed", &[("a.key", "one"), ("a.crt", "two")])?;
    let after = settings();
    assert!(before.is_some() && after != before, "connections are made anew");
    control.keep_if_new("certs/managed", &[("a.key", "one"), ("a.crt", "two")])?;
    assert_eq!(settings(), after, "nothing has changed");
    Ok(())
}

#[test]
fn a_setting_of_the_firewall_that_does_nothing_says_so() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let directives = "SecRule ARGS evil".to_owned();
    for (enabled, count) in [(true, 3), (false, 0)] {
        let waf = v1::WafConfig {
            enabled,
            custom_directives: directives.clone(),
            auto_update_rules: true,
            dos_protection: true,
            ..v1::WafConfig::default()
        };
        control.save_settings(v1::GlobalConfig { waf: Some(waf), ..v1::GlobalConfig::default() }, true, note())?;
        let plan = control.plan();
        assert_eq!(plan.troubles.iter().filter(|why| why.contains("does nothing")).count(), count, "{:?}", plan.troubles);
    }
    Ok(())
}
