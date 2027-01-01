// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Making a route of a request that had none.
//!
//! The path and the host are a stranger's words, and become part of a rule:
//! only what can be written as exactly itself is. The route starts turned
//! off, for a person to look at.

use std::collections::BTreeMap;

use beerus::{Code, Result};
use gateon_proto::v1;
use gateon_proto::v1::entry_point::Type;

use super::control::Control;
use super::fixes::{Fix, Fixer};
use crate::domain::role::Resource;
use crate::domain::routing::{in_order, is_on, protocol};
use crate::domain::rule::{Asked, Rule, is_host};
use crate::domain::target;

const LONGEST_PATH: usize = 1_024;
const LONGEST_HOST: usize = 253;
/// What only scanners ask for.
const BAIT: [&str; 4] = ["/.env", "/wp-login.php", "/.git/config", "/admin/config.php"];

/// A request that no route took.
struct Seen {
    path: String,
    host: String,
    entrypoint: v1::EntryPoint,
}

fn path(asked: &str) -> Result<String, String> {
    let refused = |why: &str| Err(format!("The path {asked:?} {why}. Nothing was changed."));
    let path = asked.split('?').next().unwrap_or_default();
    if path.is_empty() {
        return refused("says nothing of what was asked for");
    }
    if path.len() > LONGEST_PATH {
        return refused("is too long for a route");
    }
    let is_plain = path.starts_with('/') && !path.contains(|c: char| c.is_control() || matches!(c, '`' | '"' | '\\'));
    let is_canonical = !path.contains("//") && !path.split('/').any(|part| matches!(part, "." | ".."));
    if !is_plain || !is_canonical {
        return refused("cannot be written as a rule");
    }
    if BAIT.contains(&path) {
        return refused("is one that only scanners ask for; block whoever did instead");
    }
    Ok(path.to_owned())
}

fn host(asked: &str) -> Result<String, String> {
    if asked.is_empty() {
        return Ok(String::new());
    }
    let host = target::split(asked).map(|(host, _)| host.trim_end_matches('.').to_ascii_lowercase()).unwrap_or_default();
    let is_plain = host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if host.is_empty() || host.len() > LONGEST_HOST || !is_plain {
        return Err(format!("The host {asked:?} cannot be written as a rule. Nothing was changed."));
    }
    Ok(host)
}

fn label(entrypoint: &v1::EntryPoint) -> &str {
    if entrypoint.name.is_empty() { &entrypoint.id } else { &entrypoint.name }
}

impl Seen {
    fn rule(&self) -> String {
        let path = format!("Path(`{}`)", self.path);
        if self.host.is_empty() { path } else { format!("Host(`{}`) && {path}", self.host) }
    }

    fn protocol(&self) -> &'static str {
        if self.entrypoint.r#type == Type::Grpc { "grpc" } else { "http" }
    }

    fn is_taken_by(&self, route: &v1::Route) -> bool {
        let asked = Asked { method: "GET", host: &self.host, path: &self.path, header: &|_| None };
        is_on(route, &self.entrypoint.id) && Rule::parse(&route.rule).is_ok_and(|rule| rule.is_match(&asked))
    }

    /// The routes most like the one that is missing: those of this host,
    /// else those of any host, else all.
    fn neighbours<'a>(&self, routes: &[&'a v1::Route]) -> Vec<&'a v1::Route> {
        let near = routes.iter().copied().filter(|r| protocol(r) == self.protocol() && is_on(r, &self.entrypoint.id));
        let near: Vec<(&v1::Route, Rule)> = near.filter_map(|r| Some((r, Rule::parse(&r.rule).ok()?))).collect();
        let of = |is_so: &dyn Fn(&Rule) -> bool| near.iter().filter(|(_, rule)| is_so(rule)).map(|(r, _)| *r).collect::<Vec<_>>();
        let same = of(&|rule| !self.host.is_empty() && rule.host().is_some_and(|h| is_host(h, &self.host)));
        let open = of(&|rule| !rule.has_host());
        if !same.is_empty() {
            same
        } else if !open.is_empty() {
            open
        } else {
            of(&|_| true)
        }
    }
}

/// The service most of them have, and the middlewares all of those agree on.
fn usual(routes: &[&v1::Route]) -> Option<(String, Option<Vec<String>>)> {
    let mut uses = BTreeMap::<&str, usize>::new();
    for route in routes {
        *uses.entry(&route.service_id).or_default() += 1;
    }
    let (service, _) = uses.into_iter().rev().max_by_key(|(_, n)| *n)?;
    let mut lists = routes.iter().filter(|r| r.service_id == service).map(|r| &r.middlewares);
    let first = lists.next()?;
    let shared = lists.all(|list| list == first).then(|| first.clone());
    Some((service.to_owned(), shared))
}

impl Control {
    fn seen(&self, asked: &v1::ApplyRecommendationRequest) -> Result<Seen, String> {
        let entrypoints = self.objects.all::<v1::EntryPoint>();
        let named = asked.entrypoint.as_str();
        let same: Vec<_> = match entrypoints.get(named) {
            Some(one) => vec![one],
            None => entrypoints.values().filter(|e| label(e) == named).collect(),
        };
        let [entrypoint] = same[..] else {
            return Err(format!("There is no one entrypoint called {named:?} to put a route on. Nothing was changed."));
        };
        // One for TCP tells HTTP by its first bytes, and routes it.
        if entrypoint.r#type == Type::Udp {
            return Err(format!("The entrypoint {:?} does not route by path. Nothing was changed.", label(entrypoint)));
        }
        Ok(Seen { path: path(&asked.request_uri)?, host: host(&asked.host)?, entrypoint: v1::EntryPoint::clone(entrypoint) })
    }

    /// Makes a route for the request of a finding, turned off.
    pub(super) fn route_unlisted(&self, asked: &v1::ApplyRecommendationRequest, by: &Fixer) -> Fix {
        if let Some(why) = self.why_not_theirs(by, Resource::Routes, "the routes") {
            return Ok(Err(why));
        }
        let seen = match self.seen(asked) {
            Ok(seen) => seen,
            Err(why) => return Ok(Err(why)),
        };
        let routes = self.objects.all::<v1::Route>();
        let rule = seen.rule();
        let used = in_order(routes.values().map(AsRef::as_ref));
        let held = routes.values().find(|r| r.rule == rule && is_on(r, &seen.entrypoint.id)).map(AsRef::as_ref);
        if let Some(route) = held.or_else(|| used.iter().copied().find(|r| seen.is_taken_by(r))) {
            return Ok(Err(format!("The route {:?} is for {} already. Nothing was changed.", route.name, seen.path)));
        }
        let Some((service, shared)) = usual(&seen.neighbours(&used)) else {
            return Ok(Err(format!(
                "No route on {:?} shows which service this could be for. Add one by hand.",
                label(&seen.entrypoint)
            )));
        };
        let words = match &shared {
            None => "Routes to that service have different middlewares, so it has none: choose them first.".to_owned(),
            Some(list) if list.is_empty() => "It has no middlewares, like the other routes to that service.".to_owned(),
            Some(list) => format!("It has the middlewares of the other routes to that service: {}.", list.join(", ")),
        };
        let route = v1::Route {
            name: format!("unlisted {}{}", seen.host, seen.path),
            r#type: seen.protocol().into(),
            entrypoints: vec![seen.entrypoint.id.clone()],
            rule,
            service_id: service,
            middlewares: shared.unwrap_or_default(),
            disabled: true,
            ..v1::Route::default()
        };
        match self.save_object(route, by.is_admin) {
            Ok(made) => Ok(Ok(format!(
                "Made the route {:?} to the service {:?}, turned off: {}. {words} Look at it under Routes, and turn it on there.",
                made.name, made.service_id, made.rule
            ))),
            Err(e) if e.code == Code::INTERNAL || e.code == Code::UNAVAILABLE => Err(e),
            Err(e) => Ok(Err(format!("The route was not made: {}.", e.message))),
        }
    }
}
