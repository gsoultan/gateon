// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which services can be carried out as they are written. One that cannot is
//! refused when it is saved: kept, it would say one thing and do another.

use std::path::Path;

use beerus::Result;
use gateon_proto::v1::{HealthCheckType, Service, TlsClientCertSelectionStrategy as Strategy, TlsClientConfig};

use super::fail::invalid;
use super::target::{Scheme, Target};

/// How a service's backends share its requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// In turn, by weight.
    RoundRobin,
    /// To the one with the fewest requests open.
    LeastConnections,
    /// To the one that answers soonest.
    Predictive,
}

impl Policy {
    /// Reads a policy's name. Case, underscores and hyphens do not matter:
    /// the dashboard writes `roundRobin` and the files `round_robin`.
    pub fn parse(name: &str) -> Option<Self> {
        let name: String = name.trim().chars().filter(|c| !matches!(c, '_' | '-')).collect();
        Some(match name.to_ascii_lowercase().as_str() {
            "" | "rr" | "roundrobin" | "wrr" | "weightedroundrobin" => Self::RoundRobin,
            "leastconn" | "leastconnections" => Self::LeastConnections,
            "aipredictive" | "intelligent" => Self::Predictive,
            _ => return None,
        })
    }
}

/// How the targets of a service are spoken to when they do not say.
pub fn usual(service: &Service) -> Result<Scheme> {
    Ok(match service.backend_type.to_ascii_lowercase().as_str() {
        "" | "http" | "graphql" => Scheme::Http,
        "grpc" => Scheme::H2c,
        "tcp" => Scheme::Tcp,
        "udp" => Scheme::Udp,
        other => return Err(invalid(format!("backend type {other:?} is not http, grpc, graphql, tcp or udp"))),
    })
}

/// Whether a service can be carried out.
///
/// # Errors
/// Which setting cannot, and what to change.
pub fn check(service: &Service) -> Result<()> {
    let usual = usual(service)?;
    let is_stream = matches!(usual, Scheme::Tcp | Scheme::Udp);
    let policy = Policy::parse(&service.load_balancer_policy).ok_or_else(|| {
        let policy = &service.load_balancer_policy;
        invalid(format!("load balancer policy {policy:?} is not one the gateway has; use round_robin, least_conn or intelligent"))
    })?;
    if is_stream && policy == Policy::Predictive {
        return Err(invalid("a TCP or UDP service has no answers to time; use round robin or least connections"));
    }
    for target in &service.weighted_targets {
        Target::parse(&target.url, usual)?;
        if target.weight < 0 {
            return Err(invalid(format!("target {} has weight {}; a weight is 0 (standby) or more", target.url, target.weight)));
        }
    }
    let first = service.weighted_targets.first().map_or(0, |t| t.weight);
    let is_weighted = service.weighted_targets.iter().any(|t| t.weight != first);
    if is_weighted && (is_stream || policy != Policy::RoundRobin) {
        return Err(invalid(
            "these targets have different weights, and only round robin over HTTP reads them; give every target the same weight",
        ));
    }
    health(service)?;
    discovery(&service.discovery_url)?;
    match &service.tls_client_config {
        Some(tls) if tls.enabled => backend_tls(tls),
        _ => Ok(()),
    }
}

fn health(service: &Service) -> Result<()> {
    let path = service.health_check_path.trim();
    if service.health_check_type == HealthCheckType::Http && path.is_empty() {
        return Err(invalid(
            "an HTTP health check needs a path, such as /healthz; choose Auto or TCP to check each target by connecting to it",
        ));
    }
    if !path.is_empty() && (!path.starts_with('/') || path.contains(|c: char| c.is_whitespace() || c.is_control())) {
        return Err(invalid(format!("health check path {path:?} is not a path, such as /healthz")));
    }
    if !(0..=65_535).contains(&service.health_check_port) {
        return Err(invalid(format!("health check port {} is not a port", service.health_check_port)));
    }
    let protocol = service.health_check_protocol.trim().to_ascii_lowercase();
    if !["", "http", "https", "grpc", "h2", "h2c", "tcp"].contains(&protocol.as_str()) {
        return Err(invalid(format!("health check protocol {protocol:?} is not http, https, grpc, h2, h2c or tcp")));
    }
    for (name, value) in [
        ("unhealthy threshold", service.unhealthy_threshold),
        ("healthy threshold", service.healthy_threshold),
        ("health check interval", service.l4_health_check_interval_ms),
        ("health check timeout", service.l4_health_check_timeout_ms),
        ("UDP session timeout", service.l4_udp_session_timeout_s),
    ] {
        if value < 0 {
            return Err(invalid(format!("{name} is {value}; it is 0, for the usual one, or more")));
        }
    }
    Ok(())
}

fn discovery(url: &str) -> Result<()> {
    const KNOWN: [&str; 6] = ["dns", "consul", "etcd", "mdns", "eureka", "zk"];
    let is_known = |url: &str| url.split_once(':').is_some_and(|(kind, name)| KNOWN.contains(&kind) && !name.trim().is_empty());
    if url.trim().is_empty() || is_known(url.trim()) {
        return Ok(());
    }
    Err(invalid(format!("discovery URL {url:?} is not kind:name, with a kind of {}", KNOWN.join(", "))))
}

/// The certificates a backend is shown and checked against.
fn backend_tls(tls: &TlsClientConfig) -> Result<()> {
    if tls.cert_file.is_empty() != tls.key_file.is_empty() {
        return Err(invalid("backend TLS needs both a client certificate and its key, or neither"));
    }
    let given = [&tls.cert_file, &tls.key_file, &tls.ca_file, &tls.crl_file];
    for file in given.into_iter().filter(|f| !f.is_empty()) {
        readable(file)?;
    }
    let is_static = tls.cert_selection_strategy == Strategy::Static;
    if is_static && !tls.cert_identities.is_empty() {
        return Err(invalid(
            "client identities are chosen by host or by header; the static strategy presents only the client certificate",
        ));
    }
    for (i, identity) in tls.cert_identities.iter().enumerate() {
        let name = if identity.id.is_empty() { format!("#{}", i + 1) } else { identity.id.clone() };
        let refused = |why: &str| invalid(format!("client identity {name} {why}"));
        if identity.cert_file.is_empty() || identity.key_file.is_empty() {
            return Err(refused("needs both a certificate and a key"));
        }
        let is_by_host = tls.cert_selection_strategy == Strategy::ByHost;
        if (is_by_host && identity.match_hosts.is_empty()) || (!is_by_host && identity.match_header.is_empty()) {
            return Err(refused("matches nothing, so it is never presented"));
        }
        readable(&identity.cert_file)?;
        readable(&identity.key_file)?;
    }
    Ok(())
}

fn readable(file: &str) -> Result<()> {
    match std::fs::File::open(Path::new(file)) {
        Ok(_) => Ok(()),
        Err(e) => Err(invalid(format!("backend TLS: {file}: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateon_proto::v1::Target;

    fn app(change: impl FnOnce(&mut Service)) -> Service {
        let target = |url: &str| Target { url: url.into(), weight: 1, ..Target::default() };
        let mut service = Service { weighted_targets: vec![target("http://a:1"), target("http://b:1")], ..Service::default() };
        change(&mut service);
        service
    }

    fn streams(service: &mut Service, kind: &str) {
        service.backend_type = kind.into();
        for (target, url) in service.weighted_targets.iter_mut().zip(["a:1", "b:1"]) {
            target.url = url.into();
        }
    }

    #[test]
    fn a_service_does_what_it_says_or_is_refused() {
        type Change = fn(&mut Service);
        let uneven: Change = |s| s.weighted_targets.iter_mut().zip(1..).for_each(|(t, w)| t.weight = w);
        let allowed: [(&str, Change); 7] = [
            ("as it is", |_| {}),
            ("the dashboard's spelling", |s| s.load_balancer_policy = "leastConn".into()),
            ("weights in turn", uneven),
            ("no targets yet", |s| s.weighted_targets.clear()),
            ("TCP", |s| streams(s, "tcp")),
            ("discovery", |s| s.discovery_url = "dns:app.default.svc.cluster.local".into()),
            ("a check", |s| s.health_check_path = "/healthz".into()),
        ];
        for (name, change) in allowed {
            assert_eq!(check(&app(change)).map_err(|e| e.message), Ok(()), "{name}");
        }
        let refused: [(&str, Change); 15] = [
            ("policy", |s| s.load_balancer_policy = "random".into()),
            ("kind", |s| s.backend_type = "ftp".into()),
            ("targets of another kind", |s| s.backend_type = "tcp".into()),
            ("predicting TCP", |s| {
                streams(s, "tcp");
                s.load_balancer_policy = "ai_predictive".into();
            }),
            ("weights nobody reads", |s| {
                s.weighted_targets.iter_mut().zip(1..).for_each(|(t, w)| t.weight = w);
                s.load_balancer_policy = "least_conn".into();
            }),
            ("weight", |s| s.weighted_targets.iter_mut().for_each(|t| t.weight = -1)),
            ("address", |s| s.weighted_targets.iter_mut().for_each(|t| t.url = "file:///etc/passwd".into())),
            ("check without a path", |s| s.health_check_type = HealthCheckType::Http),
            ("check path", |s| s.health_check_path = "healthz".into()),
            ("check port", |s| s.health_check_port = 70_000),
            ("check protocol", |s| s.health_check_protocol = "ftp".into()),
            ("threshold", |s| s.healthy_threshold = -1),
            ("discovery", |s| s.discovery_url = "app.local".into()),
            ("half a certificate", |s| {
                s.tls_client_config = Some(TlsClientConfig { enabled: true, cert_file: "x".into(), ..Default::default() });
            }),
            ("no such file", |s| {
                s.tls_client_config = Some(TlsClientConfig { enabled: true, ca_file: "/no/such".into(), ..Default::default() });
            }),
        ];
        for (name, change) in refused {
            assert!(check(&app(change)).is_err(), "{name}");
        }
    }
}
