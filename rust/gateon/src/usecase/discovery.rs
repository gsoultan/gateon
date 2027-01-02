// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Backends that come and go without anybody changing the configuration:
//! where a service says that they are listed, they are looked up from time to
//! time.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beerus::{Code, Error, Level, Result};
use gateon_proto::v1;
use kinetio::time::timeout;
use kinetio_http::Method;

use super::control::Control;
use crate::config::{Management, Registries};
use crate::data::line::addresses;
use crate::data::names::{NEARBY, Record, Resolver, look_around};
use crate::data::remote::{Ask, ask};
use crate::data::zookeeper;
use crate::domain::discovery::{self, Found, MOST, Place};
use crate::domain::fail::invalid;
use crate::domain::service;
use crate::domain::target::{Target, is_metadata};

/// How often they are looked up, and how soon again while none were found.
const EVERY: Duration = Duration::from_secs(30);
const SOON: Duration = Duration::from_secs(5);
/// How long all of a look may take.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long the hosts on the network have to answer.
const NEARBY_PATIENCE: Duration = Duration::from_secs(1);
/// The largest answer that is read.
const MOST_BYTES: usize = 8 * 1024 * 1024;
/// How many are looked up at once.
const AT_ONCE: usize = 16;

/// What is known of one discovery URL.
#[derive(Debug, Default)]
struct Known {
    /// When it is looked up next; at once when it never was.
    due: Option<Instant>,
    is_busy: bool,
    found: Option<Arc<[Found]>>,
    /// Why the last look found nothing.
    why: Option<String>,
}

/// What was found, by discovery URL.
#[derive(Debug, Default)]
pub struct Discovered {
    known: Mutex<HashMap<String, Known>>,
    /// Who is asked for names, when it is not this host's own server.
    #[cfg(test)]
    pub(super) names: Mutex<Option<SocketAddr>>,
}

impl Discovered {
    fn known(&self) -> MutexGuard<'_, HashMap<String, Known>> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn resolver(&self) -> Resolver {
        #[cfg(test)]
        if let Some(at) = *self.names.lock().unwrap_or_else(PoisonError::into_inner) {
            return Resolver::at(at);
        }
        Resolver::own()
    }
}

/// The addresses of a host, as this host's system knows them.
async fn hosts(name: &str, port: Option<u16>) -> Result<Vec<Found>> {
    let all = addresses(name, port.unwrap_or(0)).await?;
    Ok(discovery::settled(all.iter().map(|at| Found::at(&at.ip().to_string(), port)).collect()))
}

/// Asks a registry that speaks HTTP.
async fn registry(url: &str, header: (&str, &str), body: Option<Vec<u8>>) -> Result<Vec<u8>> {
    let method = if body.is_some() { Method::Post } else { Method::Get };
    let all = [("accept", "application/json"), header];
    let headers = if header.1.is_empty() { all.get(..1).unwrap_or_default() } else { &all };
    let answer = ask(Ask { url, headers, method, body, most: MOST_BYTES, patience: PATIENCE }).await?;
    match answer.status {
        200 => Ok(answer.body),
        status => Err(Error::new(Code::UNAVAILABLE, format!("the registry answered with status {status}"))),
    }
}

impl Control {
    /// Looks a place up.
    async fn look_up(&self, place: &Place) -> Result<Vec<Found>> {
        let own = Management::of(&self.env, self.config().management.as_ref())?.addr.port();
        let may_be_link_local = self.env.link_local_targets;
        place.servers().iter().try_for_each(|server| server.check(own, may_be_link_local))?;
        let Registries { consul, consul_token } = &self.env.registries;
        match place {
            Place::Records(name) => {
                self.discovered.resolver().look_up(name, Record::Places).await.map(|all| discovery::records(&all))
            }
            Place::Name(name) => {
                let records = self.discovered.resolver().look_up(&format!("_http._tcp.{name}"), Record::Places).await;
                let found = discovery::records(&records.unwrap_or_default());
                if found.is_empty() { hosts(name, None).await } else { Ok(found) }
            }
            Place::Hosts(name, port) => hosts(name, Some(*port)).await,
            Place::Local(name, port) => {
                let near = look_around(NEARBY, name, NEARBY_PATIENCE).await.unwrap_or_default();
                let found = near.iter().map(|ip| Found::at(ip, *port)).collect::<Vec<_>>();
                // The system may know it from elsewhere.
                if found.is_empty() { hosts(name, *port).await } else { Ok(discovery::settled(found)) }
            }
            Place::Consul(name) => {
                let url = format!("{consul}/v1/health/service/{name}?passing=1");
                discovery::consul(&registry(&url, ("x-consul-token", consul_token), None).await?)
            }
            Place::Etcd { at, prefix } => {
                let (url, header) = (format!("{at}/v3/kv/range"), ("content-type", "application/json"));
                discovery::etcd_values(&registry(&url, header, Some(discovery::etcd_question(prefix))).await?)
            }
            Place::Eureka(url) => discovery::eureka_instances(&registry(url, ("", ""), None).await?),
            Place::Zookeeper { servers, path } => {
                let judge = |at: SocketAddr| {
                    let is_kept_away = is_metadata(at.ip(), may_be_link_local);
                    if is_kept_away { Err(invalid("that is the metadata service of a cloud")) } else { Ok(()) }
                };
                let mut last = invalid("no server is named");
                for (host, port) in servers {
                    match zookeeper::children((host, *port), path, MOST, &judge).await {
                        Ok(all) => {
                            return Ok(discovery::settled(all.iter().filter_map(|one| discovery::registered(one)).collect()));
                        }
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
        }
    }

    /// The backends a discovery URL led to when it was last looked up.
    pub(super) fn discovered_at(&self, url: &str) -> Arc<[Found]> {
        self.discovered.known().get(url.trim()).and_then(|one| one.found.clone()).unwrap_or_default()
    }

    /// Looks up those that are due, and comes back before they are found.
    pub fn tend_discovery(self: &Arc<Self>) {
        for url in self.due() {
            let control = self.clone();
            drop(kinetio::spawn(async move { control.discover(&url).await }));
        }
    }

    /// The discovery URLs that are to be looked up now.
    pub(super) fn due(&self) -> Vec<String> {
        let now = Instant::now();
        let services = self.objects.all::<v1::Service>();
        let urls = || services.values().map(|service| service.discovery_url.trim()).filter(|url| !url.is_empty());
        let mut known = self.discovered.known();
        known.retain(|url, _| urls().any(|one| one == url));
        let mut room = AT_ONCE.saturating_sub(known.values().filter(|one| one.is_busy).count());
        let mut due = Vec::new();
        for url in urls() {
            let one = known.entry(url.to_owned()).or_default();
            if room == 0 || one.is_busy || one.due.is_some_and(|due| due > now) {
                continue;
            }
            (one.is_busy, room) = (true, room - 1);
            due.push(url.to_owned());
        }
        due
    }

    /// Looks up one discovery URL, and keeps what is there.
    pub(super) async fn discover(self: &Arc<Self>, url: &str) {
        let looked = match Place::parse(url) {
            Ok(place) => {
                let found = timeout(PATIENCE, self.look_up(&place)).await;
                found.unwrap_or_else(|_| Err(Error::new(Code::UNAVAILABLE, "nobody answered in time")))
            }
            Err(e) => Err(e),
        };
        if self.keep_found(url, looked) {
            // Here and not on a core that has traffic to serve.
            let _ = self.run(|_| Ok(())).await;
        }
    }

    /// Keeps what was found. None found is no reason to have none: whoever
    /// keeps the list may have lost it, and the health checks tell which of
    /// the last ones are still there. Answers whether anything changed.
    fn keep_found(&self, url: &str, looked: Result<Vec<Found>>) -> bool {
        let looked = match looked {
            Ok(found) if found.is_empty() => Err("there are none".to_owned()),
            looked => looked.map_err(|e| e.message),
        };
        let mut known = self.discovered.known();
        // No service asks for it any longer.
        let Some(one) = known.get_mut(url) else { return false };
        one.is_busy = false;
        let found = match looked {
            Ok(found) => found,
            Err(why) => {
                one.due = Some(Instant::now() + if one.found.is_some() { EVERY } else { SOON });
                let is_news = one.why.as_ref() != Some(&why);
                one.why = Some(why.clone());
                drop(known);
                if is_news {
                    let about: [(&str, &dyn std::fmt::Display); 2] = [("url", &url), ("why", &why)];
                    self.log(Level::Warn, "backends could not be looked up; those found last are used", &about);
                }
                return false;
            }
        };
        one.due = Some(Instant::now() + EVERY);
        let (was_lost, is_news) = (one.why.take().is_some(), one.found.as_deref() != Some(&found));
        let count = found.len();
        if is_news {
            one.found = Some(found.into());
        }
        drop(known);
        if was_lost || is_news {
            self.log(Level::Info, "backends were looked up", &[("url", &url), ("count", &count)]);
        }
        if is_news {
            self.objects.touch();
        }
        is_news
    }

    /// The service with the backends that were found for it, which take the
    /// place of those it lists. Why any is not used goes to `troubles`.
    pub(super) fn discovered(&self, from: &Arc<v1::Service>, own: u16, troubles: &mut Vec<String>) -> Arc<v1::Service> {
        let url = from.discovery_url.trim();
        let found = if url.is_empty() { None } else { self.discovered.known().get(url).and_then(|one| one.found.clone()) };
        let (Some(found), Ok(usual)) = (found, service::usual(from)) else { return from.clone() };
        let target = |one: &Found| {
            let target = Target::parse(&one.url, usual).and_then(|target| target.check(own, self.env.link_local_targets));
            if let Err(e) = target {
                troubles.push(format!("service {:?} does without a backend that was found for it: {}", from.id, e.message));
                return None;
            }
            Some(v1::Target { url: one.url.clone(), weight: one.weight, ..v1::Target::default() })
        };
        let weighted_targets = found.iter().filter_map(target).collect();
        Arc::new(v1::Service { weighted_targets, ..v1::Service::clone(from) })
    }
}
