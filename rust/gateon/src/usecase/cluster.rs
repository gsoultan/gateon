// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Routes and services for the Ingresses and HTTPRoutes of the Kubernetes
//! cluster that the gateway runs in.
//!
//! What they ask for is compared with what there is, and the difference is
//! written. An administrator may add to such a route what an object does not
//! say, middlewares say, and that stays.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use beerus::{Code, Level, Result};
use gateon_proto::v1::{Route, Service, Target};
use kinetio::future::join;

use super::control::Control;
use crate::data::cluster::{Change, Cluster};
use crate::domain::cluster::{Asked, Backend, HttpRoute, Ingress, Object, Wishes};

/// How soon a cluster that could not be asked is asked again.
const AGAIN: Duration = Duration::from_secs(30);
/// How often it is seen to that the routes are still as they were made.
const COMPARED: Duration = Duration::from_secs(30);

/// The objects of one kind.
#[derive(Debug)]
struct Shelf<T> {
    all: BTreeMap<(String, String), T>,
    /// The version they are of, once they are known.
    version: Option<String>,
    /// Whether they were known at some time. Until then nothing that was made
    /// for one is removed.
    is_known: bool,
    again: Option<Instant>,
}

impl<T> Default for Shelf<T> {
    fn default() -> Self {
        Self { all: BTreeMap::new(), version: None, is_known: false, again: None }
    }
}

impl<T: Object> Shelf<T> {
    /// Learns what has changed. Answers with whether anything has.
    async fn follow(&mut self, cluster: &Cluster) -> Result<bool> {
        if self.again.is_some_and(|again| Instant::now() < again) {
            return Ok(false);
        }
        self.again = None;
        let learned = match self.version.clone() {
            Some(version) => self.go_on(cluster, &version).await,
            None => self.begin(cluster).await,
        };
        if let Err(e) = &learned {
            // From the beginning, and at once if that is all that is wrong.
            self.version = None;
            if e.code == Code::CONFLICT {
                return Ok(false);
            }
            self.again = Some(Instant::now() + AGAIN);
            if e.code == Code::NOT_FOUND {
                // The Gateway API is something to install.
                let is_new = !self.is_known || !self.all.is_empty();
                (self.all, self.is_known) = (BTreeMap::new(), true);
                return Ok(is_new);
            }
        }
        learned
    }

    async fn begin(&mut self, cluster: &Cluster) -> Result<bool> {
        let (all, version) = cluster.all::<T>().await?;
        self.all = all.into_iter().map(|one| (one.key(), one)).collect();
        (self.version, self.is_known) = (Some(version), true);
        Ok(true)
    }

    async fn go_on(&mut self, cluster: &Cluster, version: &str) -> Result<bool> {
        let (changes, version) = cluster.since::<T>(version).await?;
        self.version = Some(version);
        let has_changed = !changes.is_empty();
        for change in changes {
            match change {
                Change::Is(one) => drop(self.all.insert(one.key(), *one)),
                Change::Gone(one) => drop(self.all.remove(&one.key())),
            }
        }
        Ok(has_changed)
    }

    fn wishes(&self) -> Wishes {
        let (mut all, mut left) = Wishes::default();
        for (asked, not) in self.all.values().map(Object::wishes) {
            all.extend(asked);
            left.extend(not);
        }
        (all, left)
    }
}

/// What is known of the cluster, which one job has.
#[derive(Debug, Default)]
pub struct Followed {
    cluster: Option<Cluster>,
    ingresses: Shelf<Ingress>,
    routes: Shelf<HttpRoute>,
    compared: Option<Instant>,
    /// What has been told, and is still so.
    told: BTreeSet<String>,
}

/// What is to be there, and for which kinds all of it is known.
#[derive(Debug, Default)]
struct Order {
    asked: Vec<Asked>,
    known: Vec<(&'static str, &'static str)>,
}

impl Followed {
    /// Has the time come to compare the routes again.
    #[cfg(test)]
    pub fn forget_comparing(&mut self) {
        self.compared = None;
    }

    /// Has the time come to ask again for what was not answered.
    #[cfg(test)]
    pub fn forget_waiting(&mut self) {
        (self.ingresses.again, self.routes.again) = (None, None);
    }

    async fn learn(&mut self, cluster: &Cluster) -> (bool, Vec<String>) {
        let (ingresses, routes) = join(self.ingresses.follow(cluster), self.routes.follow(cluster)).await;
        let mut has_changed = false;
        let mut troubles = Vec::new();
        for (kind, learned) in [(Ingress::KIND, ingresses), (HttpRoute::KIND, routes)] {
            match learned {
                Ok(is_new) => has_changed |= is_new,
                Err(e) => troubles.push(format!("objects of the kind {kind} cannot be followed: {}", e.message)),
            }
        }
        (has_changed, troubles)
    }

    fn order(&self) -> (Order, Vec<String>) {
        let (mut asked, mut left) = self.ingresses.wishes();
        let (more, more_left) = self.routes.wishes();
        asked.extend(more);
        left.extend(more_left);
        let known = [(self.ingresses.is_known, Ingress::MADE), (self.routes.is_known, HttpRoute::MADE)];
        (Order { asked, known: known.into_iter().filter(|(is_known, _)| *is_known).map(|(_, made)| made).collect() }, left)
    }
}

/// What a service is to be; the rest of it stays.
fn service(mut of: Service, asked: &Backend) -> Service {
    (of.id, of.name, of.backend_type) = (asked.id.clone(), asked.name.clone(), "http".into());
    // The cluster's DNS knows the addresses of one. Of several, each gets its
    // part, which takes names that stand for themselves.
    if let [(only, _)] = asked.to.as_slice() {
        of.discovery_url = only.discovery();
        of.weighted_targets.clear();
        return of;
    }
    of.discovery_url.clear();
    let target = |(port, weight): &(_, i32)| {
        let url = crate::domain::cluster::Port::url(port)?;
        let held = of.weighted_targets.iter().find(|held| held.url == url).cloned();
        Some(Target { url, weight: *weight, ..held.unwrap_or_default() })
    };
    let targets = asked.to.iter().filter_map(target).collect();
    of.weighted_targets = targets;
    of
}

/// What a route is to be; the rest of it stays.
fn route(mut of: Route, asked: &Asked) -> Route {
    (of.id, of.name, of.rule) = (asked.id.clone(), asked.name.clone(), asked.rule.clone());
    (of.r#type, of.service_id) = ("http".into(), asked.backend.id.clone());
    match asked.has_acme {
        Some(true) => of.tls.get_or_insert_default().acme_enabled = true,
        Some(false) => of.tls.iter_mut().for_each(|tls| tls.acme_enabled = false),
        None => {}
    }
    of
}

impl Control {
    /// Learns what the cluster's objects ask for, and sees to it. Comes back
    /// after some seconds, or when there is something to do.
    pub async fn follow_cluster(self: &Arc<Self>, followed: &mut Followed) {
        let Some(env) = self.env().start.cluster.as_ref().filter(|_| !self.is_new()) else { return };
        let cluster = match followed.cluster.take() {
            Some(cluster) => cluster,
            None => match Cluster::of(env).await {
                Ok(cluster) => cluster,
                Err(e) => return self.tell_troubles(followed, vec![e.message]),
            },
        };
        let (has_changed, mut troubles) = followed.learn(&cluster).await;
        followed.cluster = Some(cluster);
        let is_due = followed.compared.is_none_or(|at| at.elapsed() >= COMPARED);
        if !has_changed && !is_due {
            return;
        }
        let (order, left) = followed.order();
        troubles.extend(left);
        match self.run(move |control| control.fulfil(&order)).await {
            Ok((count, refused)) => {
                followed.compared = Some(Instant::now());
                troubles.extend(refused);
                if count > 0 {
                    self.log(Level::Info, "routes follow the Kubernetes cluster", &[("changes", &count)]);
                }
            }
            Err(e) => troubles.push(e.message),
        }
        self.tell_troubles(followed, troubles);
    }

    /// Each once, for as long as it is so.
    fn tell_troubles(&self, followed: &mut Followed, troubles: Vec<String>) {
        let troubles: BTreeSet<String> = troubles.into_iter().collect();
        for why in troubles.difference(&followed.told) {
            self.log(Level::Warn, "what a Kubernetes object asks for is not done", &[("why", why)]);
        }
        followed.told = troubles;
    }

    /// Answers with how much there was to do, and what could not be done.
    ///
    /// # Errors
    /// When nothing can be written: then that is all there is to say.
    fn fulfil(&self, order: &Order) -> Result<(usize, Vec<String>)> {
        let (mut count, mut troubles) = (0, Vec::new());
        let mut note = |what: &str, done: Result<bool>| match done {
            Ok(has_changed) => {
                count += usize::from(has_changed);
                Ok(())
            }
            Err(e) if e.code == Code::UNAVAILABLE => Err(e),
            Err(e) => {
                troubles.push(format!("{what}: {}", e.message));
                Ok(())
            }
        };
        let backends: BTreeMap<&str, &Backend> = order.asked.iter().map(|one| (one.backend.id.as_str(), &one.backend)).collect();
        for (id, backend) in &backends {
            // Who may write such an object is seldom an administrator here.
            note(&backend.name, self.keep_object(id, false, |held| service(held, backend)))?;
        }
        for one in &order.asked {
            note(&one.name, self.keep_object(&one.id, false, |held| route(held, one)))?;
        }
        let asked: BTreeSet<&str> = order.asked.iter().map(|one| one.id.as_str()).collect();
        // A name of ours and an id of ours: what somebody else has made is theirs.
        let is_ours =
            |id: &str, name: &str| order.known.iter().any(|(ids, names)| id.starts_with(ids) && name.starts_with(names));
        let routes = self.objects.all::<Route>();
        for old in routes.values().filter(|one| is_ours(&one.id, &one.name) && !asked.contains(one.id.as_str())) {
            note(&old.name, self.delete_object::<Route>(&old.id).map(|()| true))?;
        }
        let routes = self.objects.all::<Route>();
        let used: BTreeSet<&str> = routes.values().map(|route| route.service_id.as_str()).collect();
        for old in self.objects.all::<Service>().values() {
            let id = old.id.as_str();
            if is_ours(id, &old.name) && !backends.contains_key(id) && !used.contains(id) {
                note(&old.name, self.delete_object::<Service>(id).map(|()| true))?;
            }
        }
        Ok((count, troubles))
    }
}
