// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is wrong with the objects as they are together.
//!
//! What is saved is checked when it is saved, and what it needs may go
//! afterwards: a service, a variable of the environment, a Redis.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use gateon_proto::v1;

use super::accounts::now;
use super::control::Control;
use crate::domain::policy::Policy;
use crate::domain::routing::{in_order, is_carried, is_on, protocol};
use crate::domain::rule::Rule;

/// The most routes that are said to be behind another.
const MOST_HIDDEN: usize = 100;

type Shelf<T> = Arc<BTreeMap<String, Arc<T>>>;

/// Why a route does not do its work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// The route.
    pub route: String,
    /// What it is called.
    pub name: String,
    /// What becomes of its requests.
    pub kind: &'static str,
    /// Why.
    pub reason: String,
}

/// A route no request reaches, because another takes them all first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hidden {
    /// The route.
    pub route: String,
    /// What it is called.
    pub name: String,
    /// What the one before it is called.
    pub behind: String,
    /// On which entrypoint.
    pub on: String,
}

/// What was found in the objects.
#[derive(Debug)]
pub struct Study {
    /// The objects that were looked through: the same ones need no second
    /// look.
    of: Objects,
    /// When they were, in seconds.
    pub at: i64,
    /// The routes that do not do their work.
    pub problems: Vec<Problem>,
    /// The routes behind others.
    pub hidden: Vec<Hidden>,
    /// The middlewares that cannot do their work, and why.
    pub broken: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub(super) struct Objects {
    pub config: Arc<v1::GlobalConfig>,
    pub routes: Shelf<v1::Route>,
    pub services: Shelf<v1::Service>,
    pub entrypoints: Shelf<v1::EntryPoint>,
    pub middlewares: Shelf<v1::Middleware>,
}

impl Objects {
    fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.config, &other.config)
            && Arc::ptr_eq(&self.routes, &other.routes)
            && Arc::ptr_eq(&self.services, &other.services)
            && Arc::ptr_eq(&self.entrypoints, &other.entrypoints)
            && Arc::ptr_eq(&self.middlewares, &other.middlewares)
    }
}

pub(super) fn label<'a>(name: &'a str, id: &'a str) -> &'a str {
    if name.trim().is_empty() { id } else { name }
}

/// What keeps a route from its work, given the middlewares that cannot do
/// theirs. A route goes on without none of them: it would be served
/// unguarded.
fn problem(route: &v1::Route, objects: &Objects, broken: &BTreeMap<String, String>) -> Option<(&'static str, String)> {
    let is_stream = matches!(protocol(route).as_str(), "tcp" | "udp");
    if !is_stream && let Err(e) = Rule::parse(&route.rule) {
        return Some(("matches_nothing", e.message));
    }
    if !route.entrypoints.is_empty() && !route.entrypoints.iter().any(|id| objects.entrypoints.contains_key(id)) {
        return Some(("matches_nothing", format!("none of its entrypoints is there any more: {}", route.entrypoints.join(", "))));
    }
    let mut reasons = Vec::new();
    match objects.services.get(&route.service_id) {
        Some(service) if service.weighted_targets.is_empty() && service.discovery_url.trim().is_empty() => {
            reasons.push(format!("the service {:?} has no targets", label(&service.name, &service.id)));
        }
        Some(_) => {}
        None if route.service_id.is_empty() => reasons.push("it has no service".to_owned()),
        None => reasons.push(format!("the service {:?} does not exist", route.service_id)),
    }
    for id in &route.middlewares {
        match (objects.middlewares.get(id), broken.get(id)) {
            (None, _) => reasons.push(format!("middleware {id:?} does not exist")),
            (Some(m), Some(why)) => reasons.push(format!("{} middleware {id:?} cannot do its work: {why}", m.r#type)),
            _ => {}
        }
    }
    if reasons.is_empty() { None } else { Some(("refuses", reasons.join("; "))) }
}

/// The routes of an entrypoint that come after one which takes all they
/// would.
fn hidden(objects: &Objects, rules: &BTreeMap<&str, Rule>, entrypoint: &v1::EntryPoint, found: &mut Vec<Hidden>) {
    let routes = in_order(objects.routes.values().map(AsRef::as_ref));
    let here = routes.into_iter().filter(|r| is_on(r, &entrypoint.id) && is_carried(r, entrypoint));
    let here: Vec<(&v1::Route, &Rule)> = here.filter_map(|r| Some((r, rules.get(r.id.as_str())?))).collect();
    for (i, (route, rule)) in here.iter().enumerate() {
        let before = here.iter().take(i).filter(|(other, _)| protocol(other) == protocol(route));
        let Some((first, _)) = before.into_iter().find(|(_, other)| other.covers(rule)) else { continue };
        if found.len() == MOST_HIDDEN {
            return;
        }
        if !found.iter().any(|h| h.route == route.id) {
            found.push(Hidden {
                route: route.id.clone(),
                name: label(&route.name, &route.id).to_owned(),
                behind: label(&first.name, &first.id).to_owned(),
                on: label(&entrypoint.name, &entrypoint.id).to_owned(),
            });
        }
    }
}

impl Control {
    fn look_through(&self, objects: Objects) -> Study {
        let audit = self.firewall_logs();
        let host = self.host(&objects.config, &audit);
        let mut broken = BTreeMap::new();
        for (id, middleware) in objects.middlewares.iter() {
            if let Err(e) = Policy::read(middleware).and_then(|policy| policy.check(middleware, &host)) {
                broken.insert(id.clone(), e.message);
            }
        }
        let in_use = objects.routes.values().filter(|r| !r.disabled);
        let problems = in_use.clone().filter_map(|route| {
            let (kind, reason) = problem(route, &objects, &broken)?;
            Some(Problem { route: route.id.clone(), name: label(&route.name, &route.id).to_owned(), kind, reason })
        });
        let problems = problems.collect();
        let rules: BTreeMap<&str, Rule> = in_use.filter_map(|r| Some((r.id.as_str(), Rule::parse(&r.rule).ok()?))).collect();
        let mut behind = Vec::new();
        for entrypoint in objects.entrypoints.values() {
            hidden(&objects, &rules, entrypoint, &mut behind);
        }
        drop(rules);
        Study { of: objects, at: now(), problems, hidden: behind, broken }
    }

    /// The objects as they are.
    pub(super) fn as_it_is(&self) -> Objects {
        Objects {
            config: self.config(),
            routes: self.objects.all(),
            services: self.objects.all(),
            entrypoints: self.objects.all(),
            middlewares: self.objects.all(),
        }
    }

    /// What is wrong with the objects as they are. They are looked through
    /// once, and again when one has changed.
    pub fn study(&self) -> Arc<Study> {
        let objects = self.as_it_is();
        let mut last = self.study.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(study) = last.as_ref().filter(|study| study.of.is_same(&objects)) {
            return study.clone();
        }
        let study = Arc::new(self.look_through(objects));
        *last = Some(study.clone());
        study
    }
}
