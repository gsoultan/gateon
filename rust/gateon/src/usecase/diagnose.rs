// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The page that says how everything is: the gateway, what it depends on,
//! what it serves, and what is the matter.

use std::cmp::Reverse;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use beerus::Result;
use gateon_proto::v1;
use rustls::NamedGroup;
use rustls::crypto::aws_lc_rs::default_provider;

use super::blocks::written;
use super::control::Control;
use super::study::{Hidden, Objects, Study, label};
use super::{VERSION, accounts::now};
use crate::data::Kind;
use crate::domain::routing::{is_carried, is_on};
use crate::domain::service::Policy;

/// The most blocks the page shows. They have a page of their own.
const MOST_BLOCKS: u32 = 50;

fn count(n: impl TryInto<i32>) -> i32 {
    n.try_into().unwrap_or(i32::MAX)
}

/// A time as `26h3m4s`.
fn spent(time: Duration) -> String {
    let (seconds, minutes, hours) = (time.as_secs() % 60, time.as_secs() / 60 % 60, time.as_secs() / 3600);
    match (hours, minutes) {
        (0, 0) => format!("{seconds}s"),
        (0, _) => format!("{minutes}m{seconds}s"),
        _ => format!("{hours}h{minutes}m{seconds}s"),
    }
}

fn taken(time: Duration) -> String {
    format!("{:.2}ms", time.as_secs_f64() * 1000.0)
}

fn dependency(name: &str, answered: Result<Duration, String>) -> v1::DependencyHealth {
    let (healthy, latency_ms, error) = match answered {
        Ok(time) => (true, taken(time), String::new()),
        Err(why) => (false, String::new(), why),
    };
    v1::DependencyHealth { name: name.into(), healthy, error, latency_ms }
}

/// A route, and whether it does its work.
fn route(route: &v1::Route, objects: &Objects, study: &Study) -> v1::RouteDiagnostic {
    let service = objects.services.get(&route.service_id);
    let problem = study.problems.iter().find(|p| p.route == route.id);
    let middlewares = route.middlewares.iter().map(|id| {
        let found = objects.middlewares.get(id);
        v1::MiddlewareDiagnostic {
            id: id.clone(),
            name: found.map_or_else(String::new, |m| m.name.clone()),
            r#type: found.map_or_else(String::new, |m| m.r#type.clone()),
            healthy: found.is_some() && !study.broken.contains_key(id),
            error: study.broken.get(id).cloned().unwrap_or_else(|| match found {
                Some(_) => String::new(),
                None => "It does not exist.".into(),
            }),
        }
    });
    let error = if route.disabled { "It is turned off.".into() } else { problem.map_or_else(String::new, |p| p.reason.clone()) };
    v1::RouteDiagnostic {
        id: route.id.clone(),
        name: route.name.clone(),
        rule: route.rule.clone(),
        service_id: route.service_id.clone(),
        service_name: service.map_or_else(String::new, |s| s.name.clone()),
        service_healthy: service.is_some_and(|s| !s.weighted_targets.is_empty() || !s.discovery_url.is_empty()),
        middlewares: middlewares.collect(),
        healthy: error.is_empty(),
        error,
    }
}

impl Hidden {
    fn finding(&self, at: i64) -> v1::Anomaly {
        let (name, behind, on) = (&self.name, &self.behind, &self.on);
        v1::Anomaly {
            r#type: "shadowed_route".into(),
            severity: "warning".into(),
            description: format!(
                "No request reaches the route {name:?} on {on:?}: {behind:?} comes first, and takes all of them."
            ),
            recommendation: format!("Give {name:?} a higher priority than {behind:?}, or narrow the rule of {behind:?}."),
            timestamp: written(at),
            source: self.route.clone(),
            route_id: self.route.clone(),
            ..v1::Anomaly::default()
        }
    }
}

impl Control {
    /// Keeps whether the Internet could be reached, and how long it took.
    pub fn keep_reached(&self, answered: Result<Duration, String>) {
        *self.reached.lock().unwrap_or_else(PoisonError::into_inner) = Some(answered);
    }

    /// Whether a client that can agrees on a key no quantum computer finds.
    pub fn is_post_quantum() -> bool {
        default_provider().kx_groups.iter().any(|group| group.name() == NamedGroup::X25519MLKEM768)
    }

    fn internet(&self) -> Result<Duration, String> {
        let reached = self.reached.lock().unwrap_or_else(PoisonError::into_inner).clone();
        reached.unwrap_or_else(|| Err("It has not been tried yet.".into()))
    }

    /// What the gateway is, and what it does for a route that asks for more
    /// than passing bytes on.
    fn titan(&self, objects: &Objects) -> v1::TitanStats {
        let is_predicted = |s: &&std::sync::Arc<v1::Service>| {
            let is_stream = ["tcp", "udp"].contains(&s.backend_type.to_ascii_lowercase().as_str());
            !is_stream && Policy::parse(&s.load_balancer_policy) == Some(Policy::Predictive)
        };
        v1::TitanStats {
            ai_model_status: "Not loaded".into(),
            ai_policy_service_count: count(objects.services.values().filter(is_predicted).count()),
            pqc_enabled: Self::is_post_quantum(),
            shunned_ip_count: count(self.filtering().blocked),
            ..v1::TitanStats::default()
        }
    }

    fn system(&self, objects: &Objects) -> v1::SystemInfo {
        let (usage, filter) = (self.usage(), self.filtering());
        #[expect(clippy::cast_precision_loss, reason = "shown with two digits")]
        let memory = usage.resident as f64 / (1024.0 * 1024.0);
        v1::SystemInfo {
            public_ip: self.public_address().map_or_else(|| "unknown".into(), |ip| ip.to_string()),
            cloudflare_reachable: self.internet().is_ok(),
            uptime: spent(self.started.elapsed()),
            goroutines: i64::try_from(usage.threads).unwrap_or(i64::MAX),
            memory_usage: format!("{memory:.2} MB"),
            cpu_usage: format!("{:.1}%", usage.cpu_percent),
            version: VERSION.into(),
            gossip: Some(self.conduct.gossip.status()),
            ebpf: filter.is_wanted.then(|| v1::EbpfStats {
                enabled: filter.place.is_some(),
                shunned_ips_count: count(filter.blocked),
                dropped_packets: filter.drops.iter().map(|(why, packets)| ((*why).to_owned(), *packets)).collect(),
            }),
            titan: Some(self.titan(objects)),
        }
    }

    /// The blocks in force, how many there are, and how the database was.
    fn blocked(&self) -> (Vec<v1::Anomaly>, i32, v1::DependencyHealth) {
        let begun = Instant::now();
        let page = self.blocks().and_then(|blocks| blocks.page(Kind::Any, now(), 0, MOST_BLOCKS));
        match page {
            Ok((blocks, total)) => {
                let health = dependency("Database", Ok(begun.elapsed()));
                (blocks.into_iter().map(Into::into).collect(), count(total), health)
            }
            // What a driver says of it may have a host and a name in it.
            Err(_) => (Vec::new(), 0, dependency("Database", Err("It does not answer; the gateway's log says why.".into()))),
        }
    }

    /// How everything is.
    pub fn diagnostics(&self) -> v1::GetDiagnosticsResponse {
        let (objects, study) = (self.as_it_is(), self.study());
        let entrypoints = objects.entrypoints.values().map(|entrypoint| {
            let here = objects.routes.values().filter(|r| is_on(r, &entrypoint.id) && is_carried(r, entrypoint));
            v1::EntryPointDiagnostic {
                id: entrypoint.id.clone(),
                name: label(&entrypoint.name, &entrypoint.id).to_owned(),
                address: entrypoint.address.clone(),
                r#type: entrypoint.r#type.as_str_name().into(),
                listening: self.is_listening(&entrypoint.id),
                routes: here.map(|r| route(r, &objects, &study)).collect(),
                ..v1::EntryPointDiagnostic::default()
            }
        });
        let (mut anomalies, total_mitigations, database) = self.blocked();
        anomalies.extend(study.hidden.iter().map(|hidden| hidden.finding(study.at)));
        anomalies.sort_by_cached_key(|a| Reverse(a.timestamp.clone()));
        v1::GetDiagnosticsResponse {
            entrypoints: entrypoints.collect(),
            recent_tls_errors: Vec::new(),
            system: Some(self.system(&objects)),
            anomalies,
            dependencies: vec![dependency("Internet (Cloudflare)", self.internet()), database],
            total_mitigations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_as_people_read_it() {
        for (seconds, text) in [(0, "0s"), (59, "59s"), (61, "1m1s"), (3600, "1h0m0s"), (93_784, "26h3m4s")] {
            assert_eq!(spent(Duration::from_secs(seconds)), text);
        }
        assert_eq!(taken(Duration::from_micros(1_234)), "1.23ms");
    }
}
