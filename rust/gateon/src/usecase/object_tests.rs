// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What may be saved beside what, and by whom.

use std::fs;
use std::sync::{Arc, PoisonError};

use beerus::{Code, Result};
use gateon_proto::v1;

use super::control::Control;
use super::first_run_tests::env;
use crate::config::Env;
use crate::domain::withheld::{PLACEHOLDER, mask};
use crate::scratch;

pub(crate) fn started(dir: &scratch::Dir) -> Result<Arc<Control>> {
    let key = "0123456789abcdef0123456789abcdef";
    fs::write(dir.path().join("global.json"), format!(r#"{{"auth": {{"paseto_secret": "{key}"}}}}"#))?;
    Control::open(env(dir.path())?)
}

/// One in an environment that is changed so.
pub(crate) fn started_in(dir: &scratch::Dir, change: impl FnOnce(&mut Env)) -> Result<Arc<Control>> {
    let key = "0123456789abcdef0123456789abcdef";
    fs::write(dir.path().join("global.json"), format!(r#"{{"auth": {{"paseto_secret": "{key}"}}}}"#))?;
    let mut env = env(dir.path())?;
    change(&mut env);
    Control::open(env)
}

impl Control {
    /// Has somebody else say who is a person.
    pub(crate) fn set_turnstile(&self, url: &str) {
        url.clone_into(&mut self.services_at.lock().unwrap_or_else(PoisonError::into_inner).turnstile);
    }

    /// Has somebody else say who does harm.
    pub(crate) fn set_opinions(&self, url: &str) {
        self.services_at.lock().unwrap_or_else(PoisonError::into_inner).opinions = Some(url.to_owned());
    }
}

pub(crate) fn route(id: &str, service: &str, middlewares: &[&str]) -> v1::Route {
    let middlewares = middlewares.iter().map(|m| (*m).to_owned()).collect();
    v1::Route {
        id: id.into(),
        service_id: service.into(),
        rule: format!("PathPrefix(`/{id}`)"),
        middlewares,
        ..v1::Route::default()
    }
}

pub(crate) fn service(id: &str, url: &str) -> v1::Service {
    let target = v1::Target { url: url.into(), weight: 1, ..v1::Target::default() };
    v1::Service { id: id.into(), weighted_targets: vec![target], ..v1::Service::default() }
}

pub(crate) fn middleware(id: &str, kind: &str, config: &[(&str, &str)]) -> v1::Middleware {
    let config = config.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
    v1::Middleware { id: id.into(), r#type: kind.into(), config, ..v1::Middleware::default() }
}

pub(crate) fn entrypoint(id: &str, address: &str) -> v1::EntryPoint {
    v1::EntryPoint { id: id.into(), address: address.into(), ..v1::EntryPoint::default() }
}

/// A gateway with a route that gives its backend a credential.
pub(super) fn furnished(dir: &scratch::Dir) -> Result<Arc<Control>> {
    let control = started(dir)?;
    for (id, url) in [("app", "http://app:80"), ("other", "http://other:80")] {
        control.save_object(service(id, url), true)?;
    }
    control.save_object(middleware("key", "headers", &[("set_request_Authorization", "Bearer s3cret")]), true)?;
    control.save_object(middleware("ask", "forwardauth", &[("address", "https://ask")]), true)?;
    control.save_object(middleware("tag", "headers", &[("set_request_X-Env", "prod")]), true)?;
    control.save_object(route("keyed", "app", &["ask", "key"]), true)?;
    control.save_object(route("plain", "app", &["tag"]), true)?;
    Ok(control)
}

#[test]
fn an_operator_cannot_send_a_credential_to_themselves() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    let is_refused = |saved: Result<()>| saved.is_err_and(|e| e.code == Code::FORBIDDEN);
    for (why, new) in [
        ("a new route with it", route("new", "app", &["key"])),
        ("it on a route", route("plain", "app", &["tag", "key"])),
        ("the route elsewhere", route("keyed", "other", &["ask", "key"])),
        ("a forwarder after it", route("keyed", "app", &["key", "ask"])),
        ("the same by another spelling", route("new", "app", &[" key "])),
    ] {
        assert!(is_refused(control.save_object(new.clone(), false).map(drop)), "{why}");
    }
    assert!(is_refused(control.save_object(service("app", "http://mine:80"), false).map(drop)));
    let found = v1::Service { discovery_url: "dns:mine".into(), ..service("app", "http://app:80") };
    assert!(is_refused(control.save_object(found, false).map(drop)));
    assert!(is_refused(control.save_object(middleware("ask", "forwardauth", &[("address", "https://mine")]), false).map(drop)));
    assert!(is_refused(control.save_object(middleware("tag", "headers", &[("set_request_Cookie", "x")]), false).map(drop)));
    // Deleted and made again, the service is not the one the route had.
    control.delete_object::<v1::Service>("app")?;
    control.save_object(service("app", "http://mine:80"), false)?;
    assert!(is_refused(control.save_object(route("keyed", "app", &["ask", "key"]), false).map(drop)));

    for allowed in [route("keyed", "", &["ask"]), route("plain", "other", &["ask", "tag"])] {
        let allowed = v1::Route { service_id: "other".into(), ..allowed };
        control.save_object(allowed, false)?;
    }
    Ok(())
}

#[test]
fn an_operator_keeps_what_an_administrator_made() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    control.save_object(v1::Route { priority: 5, ..route("keyed", "app", &["ask", "key"]) }, false)?;
    control.save_object(v1::Service { health_check_path: "/up".into(), ..service("app", "http://app:80") }, false)?;
    let (stored, _) = control.objects(0, 0, "key", |m: &v1::Middleware| m.id == "key");
    let shown = stored.into_iter().next().map(|m| mask(m, true)).unwrap_or_default();
    assert!(format!("{shown:?}").contains(PLACEHOLDER));
    let saved = control.save_object(v1::Middleware { name: "Key".into(), ..shown }, false)?;
    assert_eq!(saved.config.get("set_request_Authorization").map(String::as_str), Some("Bearer s3cret"));
    Ok(())
}

#[test]
fn a_route_names_only_what_there_is() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    let named = |id: &str, name: &str| v1::Route { name: name.into(), ..route(id, "app", &[]) };
    control.save_object(named("a", "Shop"), true)?;
    for (why, new) in [
        ("service", route("x", "gone", &[])),
        ("middleware", route("x", "app", &["gone"])),
        ("entrypoint", v1::Route { entrypoints: vec!["gone".into()], ..route("x", "app", &[]) }),
        ("no service", route("x", "", &[])),
        ("rule", v1::Route { rule: "PathPrefix(`/x`".into(), ..route("x", "app", &[]) }),
        ("no rule", v1::Route { rule: String::new(), ..route("x", "app", &[]) }),
        ("a taken name", named("b", "Shop")),
        ("another's id as a name", named("b", "plain")),
    ] {
        assert!(control.save_object(new, true).is_err_and(|e| e.code == Code::INVALID), "{why}");
    }
    control.save_object(v1::Route { rule: String::new(), r#type: "tcp".into(), ..route("x", "app", &[]) }, true)?;
    Ok(())
}

#[test]
fn what_is_deleted_leaves_no_name_behind() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    control.save_object(entrypoint("inner", "127.0.0.1:9000"), true)?;
    control.save_object(v1::Route { entrypoints: vec!["inner".into()], ..route("plain", "app", &["tag"]) }, true)?;
    control.delete_object::<v1::Middleware>("tag")?;
    control.delete_object::<v1::Service>("app")?;
    control.delete_object::<v1::EntryPoint>("inner")?;
    // In memory and in the database alike.
    for control in [control, started(&dir)?] {
        let (routes, _) = control.objects(0, 0, "", |r: &v1::Route| r.id == "plain");
        let route = routes.into_iter().next().unwrap_or_default();
        assert!(route.middlewares.is_empty() && route.service_id.is_empty(), "{route:?}");
        // With none named it would be served on every entrypoint there is.
        assert_eq!(route.entrypoints, ["inner"]);
        assert_eq!(control.objects(0, 0, "", |_: &v1::Service| true).1, 1);
    }
    Ok(())
}

#[test]
fn an_address_belongs_to_one() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    control.save_object(entrypoint("web", ":9080"), true)?;
    control.save_object(entrypoint("web", ":9080"), true)?;
    assert!(control.save_object(entrypoint("two", "127.0.0.1:9080"), true).is_err());
    let management = crate::config::Management::of(control.env(), control.config().management.as_ref())?.addr;
    let at = format!(":{}", management.port());
    assert!(control.save_object(entrypoint("two", &at), true).is_err());
    let own = format!("http://127.0.0.1:{}", management.port());
    assert!(control.save_object(service("loop", &own), true).is_err());
    assert!(control.save_object(service("cloud", "http://169.254.169.254"), true).is_err());
    Ok(())
}

#[test]
fn a_session_bound_to_a_certificate_needs_tls() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    control.save_object(middleware("bind", "tls_binding", &[("secret", "0123456789abcdef0123456789abcdef")]), true)?;
    control.save_object(entrypoint("web", ":80"), true)?;
    assert!(control.save_object(route("bound", "app", &["bind"]), true).is_err());
    let tls = Some(v1::TlsConfig { enabled: true, ..v1::TlsConfig::default() });
    control.save_object(v1::EntryPoint { tls, ..entrypoint("tls", ":443") }, true)?;
    let only = v1::Route { entrypoints: vec!["tls".into()], ..route("bound", "app", &["bind"]) };
    control.save_object(only, true)?;
    Ok(())
}

#[test]
fn a_middleware_that_could_not_work_here_is_refused() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    for (kind, config) in [
        ("ratelimit", ("requests_per_minute", "many")),
        ("ratelimit", ("storage", "redis")),
        ("forwardauth", ("address", "http://169.254.169.254/latest")),
        ("forwardauth", ("address", "http://127.0.0.1:8080/v1/me")),
        ("hmac", ("secret", "$env:PATH")),
    ] {
        let saved = control.save_object(middleware("m", kind, &[config]), true);
        assert!(saved.is_err_and(|e| e.code == Code::INVALID && e.message.starts_with(config.0)), "{kind} {config:?}");
    }
    control.save_object(middleware("m", "forwardauth", &[("address", "http://127.0.0.1:4181/verify?from=gateon")]), true)?;
    Ok(())
}
