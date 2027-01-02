// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whom the gateway could not work without, and so does not block because a
//! Wardeon hub asks for it. Somebody who is signed in here still may.

use std::collections::VecDeque;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use beerus::Result;
use gateon_proto::v1;
use kinetio::time::timeout;

use super::control::Control;
use super::store::server;
use crate::data::Place;
use crate::data::host::interfaces;
use crate::data::names::Resolver;
use crate::domain::discovery::Place as Registry;
use crate::domain::hub::Hub;
use crate::domain::network::{Network, client};
use crate::domain::target::{Scheme, Target, split};

/// How long all names together may take. What is not found by then is not
/// protected: a name server that is down must not keep an attacker in.
const PATIENCE: Duration = Duration::from_secs(3);
/// How many names are looked up, and how many of them at once.
const MOST: (usize, usize) = (256, 4);

/// Somebody, and why they are not blocked.
type Need<T> = (T, String);

/// The names that are to be looked up, and who was found.
type Search = (VecDeque<Need<String>>, Vec<Need<IpAddr>>);

/// All of them, by what a block of them would be for.
#[derive(Clone, Debug, Default)]
pub(super) struct Needs(Arc<[Need<IpAddr>]>);

impl Needs {
    /// Why a block of `ip` would hurt, if it would. One of an address of
    /// version 6 is for its whole /64.
    pub(super) fn why_not(&self, ip: IpAddr) -> Option<&str> {
        self.0.iter().find(|(one, _)| *one == client(ip)).map(|(_, why)| why.as_str())
    }
}

/// Whether a block of `ip` takes in anybody of `network`.
pub(super) fn is_within_reach(ip: IpAddr, network: &Network) -> bool {
    let base = client(ip);
    let Some(reach) = Network::parse(&format!("{base}/{}", if base.is_ipv4() { 32 } else { 64 })) else { return true };
    let (one, other) = (reach.span(), network.span());
    one.0 <= other.1 && other.0 <= one.1
}

fn target(text: &str) -> Option<String> {
    Target::parse(text, Scheme::Http).ok().map(|target| target.host)
}

/// The hosts of a database, whose URL may name several.
fn of_database(place: &Place) -> Vec<String> {
    let Place::Postgres(_) = place else { return Vec::new() };
    let shown = place.to_string();
    let hosts = shown.split('/').next().unwrap_or_default();
    hosts.split(',').filter_map(|one| split(one)).map(|(host, _)| host.to_owned()).collect()
}

/// Looks the names up, until there are none left or nobody waits.
async fn resolved(names: VecDeque<Need<String>>) -> Vec<Need<IpAddr>> {
    let found = Arc::new(Mutex::<Search>::new((names, Vec::new())));
    let works: Vec<_> = std::iter::repeat_with(|| {
        let found = found.clone();
        kinetio::spawn_blocking(move || {
            loop {
                let next = found.lock().unwrap_or_else(PoisonError::into_inner).0.pop_front();
                let Some((name, why)) = next else { return };
                let all: Vec<_> = (name.as_str(), 0).to_socket_addrs().into_iter().flatten().collect();
                let all = all.into_iter().map(|at| (client(at.ip()), why.clone()));
                found.lock().unwrap_or_else(PoisonError::into_inner).1.extend(all);
            }
        })
    })
    .take(MOST.1)
    .collect();
    let all = async {
        for work in works {
            work.await;
        }
    };
    let _ = timeout(PATIENCE, all).await;
    let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
    found.0.clear();
    std::mem::take(&mut found.1)
}

impl Control {
    /// The hosts that are named somewhere in what is configured.
    fn needed_hosts(&self, hub: &Hub) -> Vec<Need<String>> {
        let config = self.config();
        let mut all: Vec<Need<String>> = Vec::new();
        let mut add = |what: &str, hosts: Vec<String>| {
            all.extend(hosts.into_iter().map(|host| (host, format!("it is the address of {what}"))));
        };
        add("the Wardeon hub", target(&hub.url).into_iter().collect());
        let redis = server(config.redis.as_ref(), &self.env().redis).ok().flatten();
        add("this gateway's Redis", redis.into_iter().flat_map(|redis| redis.nodes).map(|(host, _)| host).collect());
        let (auth, data) = (config.auth.as_ref(), &self.env().data_dir);
        let places = [Place::configured(auth, data).ok(), Place::of_trail(config.audit.as_ref(), auth, data).ok().flatten()];
        add("a database of this gateway", places.iter().flatten().flat_map(of_database).collect());
        for service in self.objects.all::<v1::Service>().values() {
            let name = if service.name.is_empty() { &service.id } else { &service.name };
            let mut hosts: Vec<_> = service.weighted_targets.iter().filter_map(|one| target(&one.url)).collect();
            hosts.extend(self.discovered_at(&service.discovery_url).iter().filter_map(|one| target(&one.url)));
            add(&format!("a backend of this gateway, of the service {name}"), hosts);
            let registry = match Registry::parse(&service.discovery_url) {
                Ok(Registry::Consul(_)) => target(&self.env().registries.consul).into_iter().collect(),
                Ok(place) => place.servers().into_iter().map(|server| server.host).collect(),
                Err(_) => Vec::new(),
            };
            add("a registry this gateway finds backends in", registry);
        }
        all
    }

    /// Everybody the gateway needs, with their addresses.
    ///
    /// # Errors
    /// When nothing can be found out.
    pub(super) async fn needs(self: &Arc<Self>, hub: Hub) -> Result<Needs> {
        let found = self.run(move |control| {
            let own = interfaces().into_iter().flat_map(|one| one.addresses);
            let own = own.map(|ip| (client(ip), "it is an address of the gateway's own host".to_owned()));
            let servers = Resolver::own().servers.into_iter().map(|at| client(at.ip()));
            let servers = servers.map(|ip| (ip, "it is the address of a name server this gateway uses".to_owned()));
            Ok((own.chain(servers).collect::<Vec<_>>(), control.needed_hosts(&hub)))
        });
        let (mut known, hosts) = found.await?;
        let mut names = VecDeque::new();
        for (host, why) in hosts {
            match host.parse::<IpAddr>() {
                Ok(ip) => known.push((client(ip), why)),
                Err(_) if names.len() < MOST.0 && !names.iter().any(|(one, _)| *one == host) => names.push_back((host, why)),
                Err(_) => {}
            }
        }
        known.extend(resolved(names).await);
        Ok(Needs(known.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_reaches_all_of_one_customer() {
        let is = |ip: &str, network: &str| {
            ip.parse().ok().zip(Network::parse(network)).is_some_and(|(ip, network)| is_within_reach(ip, &network))
        };
        assert!(is("203.0.113.7", "203.0.113.0/24") && !is("203.0.114.7", "203.0.113.0/24"));
        assert!(is("2001:db8::7", "2001:db8::1/128") && !is("2001:db8:0:1::7", "2001:db8::1/128"));
        assert!(is("2001:db8::7", "2001:db8::/32") && is("::ffff:10.0.0.1", "10.0.0.0/8"));
    }

    #[test]
    fn a_database_may_be_on_several_hosts() {
        let of = |url: &str| of_database(&Place::Postgres(url.into()));
        assert_eq!(
            of("postgres://ann:p%40ss@db1.example:5432,[2001:db8::1]:5433/gateon?sslmode=require"),
            ["db1.example", "2001:db8::1"]
        );
        assert_eq!(of("postgres://db.example/gateon"), ["db.example"]);
        assert!(of_database(&Place::Sqlite("gateon.db".into())).is_empty());
    }
}
