// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What an object may be among the others, and what only an administrator
//! may save.
//!
//! Some middlewares give the backend a credential nobody can read back. An
//! operator may write routes, services and middlewares, so without this they
//! could point such a route at a server of theirs and read it there. Only an
//! administrator may put a credential on a route, move a route that has one
//! to another backend, or send its requests anywhere else after it.

use std::sync::Arc;

use beerus::{Code, Error, Result};
use gateon_proto::v1;
use gateon_proto::v1::entry_point::Type;

use super::objects::{Around, Objects};
use crate::domain::discovery::Place;
use crate::domain::fail::invalid;
use crate::domain::policy::Policy;
use crate::domain::service::usual;
use crate::domain::target::Target;
use crate::domain::{entrypoint as entry, withheld};

fn administrator() -> Error {
    Error::new(
        Code::FORBIDDEN,
        "only an administrator may put a middleware with a credential on a route, point such a route at another backend, \
         or send its requests to a middleware's own destination",
    )
}

fn middleware_of(objects: &Objects, id: &str) -> Option<Arc<v1::Middleware>> {
    objects.all::<v1::Middleware>().get(id).cloned()
}

fn is_credential(objects: &Objects, id: &str) -> bool {
    middleware_of(objects, id).is_some_and(|m| withheld::carries_credential(&m))
}

fn has_credential(objects: &Objects, route: &v1::Route) -> bool {
    route.middlewares.iter().any(|id| is_credential(objects, id))
}

/// The pairs of a credential and something after it that sends requests
/// elsewhere.
fn exposures<'a>(objects: &Objects, route: &'a v1::Route) -> Vec<(&'a str, &'a str)> {
    let mut credentials = Vec::new();
    let mut found = Vec::new();
    for id in &route.middlewares {
        if is_credential(objects, id) {
            credentials.push(id.as_str());
        } else if middleware_of(objects, id).is_some_and(|m| withheld::is_forwarder(&m)) {
            found.extend(credentials.iter().map(|credential| (*credential, id.as_str())));
        }
    }
    found
}

/// A route names what there is, has a name of its own, and keeps what an
/// administrator decided.
pub fn route(route: &mut v1::Route, around: &Around<'_>) -> Result<()> {
    for list in [&mut route.middlewares, &mut route.entrypoints] {
        list.iter_mut().for_each(|id| *id = id.trim().to_owned());
        list.retain(|id| !id.is_empty());
    }
    let objects = around.objects;
    let routes = objects.all::<v1::Route>();
    let stored = routes.get(&route.id).map(Arc::as_ref);
    if !around.is_admin {
        let was_there = |id: &String| stored.is_some_and(|s| s.middlewares.contains(id));
        let is_new = route.middlewares.iter().any(|id| is_credential(objects, id) && !was_there(id));
        let is_moved = stored.is_some_and(|s| s.service_id != route.service_id) && has_credential(objects, route);
        let before = stored.map(|s| exposures(objects, s)).unwrap_or_default();
        if is_new || is_moved || exposures(objects, route).iter().any(|pair| !before.contains(pair)) {
            return Err(administrator());
        }
    }
    // What was named before may have gone since; only what is new has to be.
    let known = |id: &String, before: fn(&v1::Route) -> &Vec<String>| stored.is_some_and(|s| before(s).contains(id));
    let services = objects.all::<v1::Service>();
    if !route.service_id.is_empty() && !services.contains_key(&route.service_id) {
        return Err(invalid(format!("there is no service {:?}", route.service_id)));
    }
    if let Some(id) = route.middlewares.iter().find(|id| middleware_of(objects, id).is_none() && !known(id, |r| &r.middlewares)) {
        return Err(invalid(format!("there is no middleware {id:?}; without it the route would be served unguarded")));
    }
    let entrypoints = objects.all::<v1::EntryPoint>();
    if let Some(id) = route.entrypoints.iter().find(|id| !entrypoints.contains_key(*id) && !known(id, |r| &r.entrypoints)) {
        return Err(invalid(format!("there is no entrypoint {id:?}")));
    }
    let label = |r: &v1::Route| if r.name.is_empty() { r.id.clone() } else { r.name.clone() };
    let name = label(route);
    if let Some(other) = routes.values().find(|r| r.id != route.id && !name.is_empty() && label(r) == name) {
        return Err(invalid(format!("route name is already in use: route {} is already called {name:?}", other.id)));
    }
    binding(route, objects)
}

/// A session bound to a client's certificate needs connections that have
/// one.
fn binding(route: &v1::Route, objects: &Objects) -> Result<()> {
    if !route.middlewares.iter().any(|id| middleware_of(objects, id).is_some_and(|m| m.r#type == "tls_binding")) {
        return Ok(());
    }
    let entrypoints = objects.all::<v1::EntryPoint>();
    let is_served = |e: &&Arc<v1::EntryPoint>| route.entrypoints.is_empty() || route.entrypoints.contains(&e.id);
    let is_plain =
        |e: &&Arc<v1::EntryPoint>| !matches!(e.r#type, Type::Tcp | Type::Udp) && !e.tls.as_ref().is_some_and(|tls| tls.enabled);
    match entrypoints.values().filter(is_served).find(is_plain) {
        Some(e) => Err(invalid(format!(
            "a tls_binding middleware binds a session to a client certificate, and entrypoint {:?} has no TLS; \
             serve the route on entrypoints with TLS only, or remove the middleware",
            e.id
        ))),
        None => Ok(()),
    }
}

/// A service reaches no address that would trust it, and stays where its
/// routes' credentials are meant to go.
pub fn service(service: &mut v1::Service, around: &Around<'_>) -> Result<()> {
    let kind = usual(service)?;
    for target in &service.weighted_targets {
        Target::parse(&target.url, kind)?.check(around.management.port(), around.may_be_link_local)?;
    }
    // Nor is one of those asked where the backends are.
    if !service.discovery_url.trim().is_empty() {
        let place = Place::parse(&service.discovery_url)?;
        place.servers().iter().try_for_each(|at| at.check(around.management.port(), around.may_be_link_local))?;
    }
    let objects = around.objects;
    let stored = objects.all::<v1::Service>().get(&service.id).cloned();
    // Files that have gone since it was saved keep nobody from changing
    // something else of it.
    if let Some(tls) = service.tls_client_config.as_ref()
        && stored.as_ref().and_then(|s| s.tls_client_config.as_ref()) != Some(tls)
    {
        around.files.try_backend_tls(tls)?;
    }
    let Some(stored) = stored.filter(|_| !around.is_admin) else {
        return Ok(());
    };
    let places = |s: &v1::Service| {
        let mut urls: Vec<String> = s.weighted_targets.iter().map(|t| t.url.trim().to_owned()).collect();
        urls.sort_unstable();
        (urls, s.discovery_url.trim().to_owned())
    };
    let is_moved = places(&stored) != places(service);
    let uses = |route: &v1::Route| route.service_id == service.id && has_credential(objects, route);
    if is_moved && !objects.routes_with(uses).is_empty() { Err(administrator()) } else { Ok(()) }
}

/// An entrypoint has a socket to itself.
pub fn entrypoint(entrypoint: &mut v1::EntryPoint, around: &Around<'_>) -> Result<()> {
    entry::settle(entrypoint)?;
    if entry::is_management(entrypoint, (around.management.ip(), around.management.port())) {
        return Err(invalid(format!("address {} is the management listener's ({})", entrypoint.address, around.management)));
    }
    let others = around.objects.all::<v1::EntryPoint>();
    match others.values().find(|e| e.id != entrypoint.id && entry::is_clash(e, entrypoint)) {
        Some(other) => Err(invalid(format!("address {} is entrypoint {:?}'s", entrypoint.address, other.id))),
        None => Ok(()),
    }
}

/// A middleware keeps the secrets it was shown placeholders for, and sends
/// requests that have a credential only where an administrator said.
pub fn middleware(middleware: &mut v1::Middleware, around: &Around<'_>) -> Result<()> {
    let objects = around.objects;
    let stored = middleware_of(objects, &middleware.id);
    withheld::restore(middleware, stored.as_deref())?;
    let policy = Policy::read(middleware)?;
    policy.check(middleware, &around.host)?;
    for (setting, url) in policy.addresses() {
        let checked = url.target.check(around.management.port(), around.may_be_link_local);
        checked.map_err(|e| invalid(format!("{setting}: {}", e.message)))?;
    }
    if around.is_admin {
        return Ok(());
    }
    let is_same = stored
        .is_some_and(|s| (&s.r#type, &s.config, &s.wasm_blob) == (&middleware.r#type, &middleware.config, &middleware.wasm_blob));
    let routes = objects.routes_with(|route| route.middlewares.contains(&middleware.id));
    let is_exposed = withheld::is_forwarder(middleware) && routes.iter().any(|route| has_credential(objects, route));
    // Given one where it had none, it puts a credential on those routes.
    let is_new = withheld::carries_credential(middleware) && !routes.is_empty() && !is_credential(objects, &middleware.id);
    if !is_same && (is_exposed || is_new) { Err(administrator()) } else { Ok(()) }
}
