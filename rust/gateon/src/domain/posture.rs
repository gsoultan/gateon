// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How well the gateway is protected, by its settings.
//!
//! Traffic has no say in it: a score that moves with what attackers do is
//! one they can move.

use std::collections::BTreeMap;
use std::sync::Arc;

use gateon_proto::v1::entry_point::Type;
use gateon_proto::v1::{EntryPoint, GlobalConfig, Middleware, Route};
use gateon_waf::switches::Switches;

use super::entrypoint;
use super::policy::{Policy, Work};
use super::routing::protocol;

/// The most places that are listed where the firewall does not see.
const MOST: usize = 200;

/// What a firewall does with an attack; the later the better.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    /// There is none.
    #[default]
    Off,
    /// It looks for none of the attacks it knows.
    Bare,
    /// It writes it down.
    Detect,
    /// It refuses it.
    Enforce,
}

impl Mode {
    /// Of a firewall with these switches.
    fn of(switches: Option<&Switches>) -> Self {
        match switches {
            None => Self::Off,
            Some(s) if !s.stops_attacks() => Self::Bare,
            Some(s) if s.is_audit_only => Self::Detect,
            Some(_) => Self::Enforce,
        }
    }

    /// Its name for programs.
    pub fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Bare => "no_categories",
            Self::Detect => "detect",
            Self::Enforce => "enforce",
        }
    }

    fn words(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Bare => "on with every attack category switched off",
            Self::Detect => "detecting only (audit)",
            Self::Enforce => "blocking",
        }
    }

    fn credit(self) -> f64 {
        match self {
            Self::Off | Self::Bare => 0.0,
            Self::Detect => 0.5,
            Self::Enforce => 1.0,
        }
    }
}

/// What is judged.
pub struct Setup<'a> {
    /// The settings.
    pub config: &'a GlobalConfig,
    /// What the gateway's firewall runs, if it is on.
    pub firewall: Option<Switches>,
    /// The routes that are in use.
    pub routes: Vec<&'a Route>,
    /// The middlewares, by id.
    pub middlewares: &'a BTreeMap<String, Arc<Middleware>>,
    /// The entrypoints.
    pub entrypoints: Vec<&'a EntryPoint>,
    /// Whether entrypoints answer for the management API.
    pub is_management_public: bool,
    /// Whether anybody who reaches the management listener may connect.
    pub is_management_open: bool,
}

/// How many HTTP routes have which protection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    /// All there are.
    pub total: u32,
    /// Whose firewall refuses attacks.
    pub enforcing: u32,
    /// Whose firewall writes them down.
    pub detecting: u32,
    /// Without one.
    pub off: u32,
    /// Whose firewall looks for none.
    pub bare: u32,
    /// Whose uploads are compared with signatures.
    pub scanning: u32,
    /// Who tell people from programs.
    pub bots: u32,
    /// That bound what one client may ask for.
    pub limited: u32,
}

/// A place the firewall does not see, or does nothing about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spot {
    /// What is the matter there.
    pub kind: &'static str,
    /// The route; none when it is so for all.
    pub route: Option<(String, String)>,
}

/// One protection.
#[derive(Clone, Debug, PartialEq)]
pub struct Protection {
    /// Its name for programs.
    pub id: &'static str,
    /// Its name for people.
    pub label: &'static str,
    /// How much of the score it is.
    pub weight: u32,
    /// How much of that it earns, from 0 to 1.
    pub credit: f64,
    /// Why so much.
    pub detail: String,
}

impl Setup<'_> {
    fn middlewares_of<'a>(&'a self, route: &'a Route, kind: &'a str) -> impl Iterator<Item = &'a Middleware> {
        let all = route.middlewares.iter().filter_map(|id| self.middlewares.get(id.trim()));
        all.map(AsRef::as_ref).filter(move |m| m.r#type == kind)
    }

    fn has(&self, route: &Route, kind: &str) -> bool {
        self.middlewares_of(route, kind).next().is_some()
    }

    /// What the firewall in front of a route does. A route with its own has
    /// only that one; of several the strictest decides, for each refuses by
    /// itself.
    fn mode(&self, route: &Route) -> Mode {
        let own = self.middlewares_of(route, "waf");
        let own = own.map(|m| Switches::of_route(|name| m.config.get(name).map(String::as_str), self.firewall.as_ref()));
        own.map(|switches| Mode::of(Some(&switches))).max().unwrap_or_else(|| self.gateway_mode())
    }

    /// What the gateway's firewall does.
    pub fn gateway_mode(&self) -> Mode {
        Mode::of(self.firewall.as_ref())
    }

    fn is_scanned(&self, route: &Route) -> bool {
        self.middlewares_of(route, "file_security")
            .any(|m| Policy::read(m).is_ok_and(|p| matches!(p.work, Work::Uploads(uploads) if uploads.signatures.is_some())))
    }

    /// Counts the HTTP routes.
    pub fn coverage(&self) -> Coverage {
        let mut found = Coverage::default();
        for route in self.routes.iter().filter(|r| !is_stream(r)) {
            found.total += 1;
            let of_mode = match self.mode(route) {
                Mode::Off => &mut found.off,
                Mode::Bare => &mut found.bare,
                Mode::Detect => &mut found.detecting,
                Mode::Enforce => &mut found.enforcing,
            };
            *of_mode += 1;
            found.scanning += u32::from(self.is_scanned(route));
            found.bots += u32::from(self.has(route, "bot_management"));
            found.limited += u32::from(self.has(route, "ratelimit") || self.has(route, "inflightreq"));
        }
        found
    }

    /// Where the firewall sees nothing or does nothing, and how many more
    /// such places there are than are listed.
    pub fn blind_spots(&self) -> (Vec<Spot>, usize) {
        let mut found = Vec::new();
        for route in &self.routes {
            let name = if route.name.trim().is_empty() { &route.id } else { &route.name };
            let mut add = |kind| found.push(Spot { kind, route: Some((route.id.clone(), name.trim().to_owned())) });
            match protocol(route).as_str() {
                // Nobody is turned away from UDP, so that it is open to all
                // is no finding.
                "udp" => add("l4_passthrough"),
                "tcp" => {
                    add("l4_passthrough");
                    if !self.has(route, "ipfilter") {
                        add("l4_open_to_all");
                    }
                }
                _ => match self.mode(route) {
                    Mode::Off => add("waf_off"),
                    Mode::Bare => add("waf_no_categories"),
                    Mode::Detect => add("waf_detect_only"),
                    Mode::Enforce => {}
                },
            }
        }
        found.sort_by_cached_key(|spot| (spot.kind, spot.route.as_ref().map(|(id, name)| (name.clone(), id.clone()))));
        let more = found.len().saturating_sub(MOST - 1);
        found.truncate(MOST - 1);
        // True of every gateway: what is sent over an open WebSocket is not
        // a request.
        found.push(Spot { kind: "websocket_messages", route: None });
        (found, more)
    }

    /// The protections the score is made of.
    pub fn protections(&self) -> [Protection; 5] {
        [self.firewall(), self.tls(), self.management(), self.anomalies(), self.trail()]
    }

    fn firewall(&self) -> Protection {
        let routes = self.coverage();
        let (credit, mut detail) = if routes.total == 0 {
            let mode = self.gateway_mode();
            (mode.credit(), format!("No HTTP route yet; the gateway-wide WAF is {}.", mode.words()))
        } else {
            let earned =
                f64::from(routes.enforcing) * Mode::Enforce.credit() + f64::from(routes.detecting) * Mode::Detect.credit();
            let detail = format!(
                "{} of {} routes blocking, {} detecting only (audit), {} with no WAF.",
                routes.enforcing, routes.total, routes.detecting, routes.off
            );
            (earned / f64::from(routes.total), detail)
        };
        if routes.bare > 0 {
            detail += &format!(" {} run a WAF with every attack category switched off, which earns nothing.", routes.bare);
        }
        let off: Vec<&str> = self.firewall.as_ref().map(|s| s.attacks_left_out().collect()).unwrap_or_default();
        if !off.is_empty() {
            detail += &format!(" The gateway-wide WAF does not look for: {}.", off.join(", "));
        }
        Protection { id: "waf", label: "Web application firewall", weight: 40, credit, detail }
    }

    fn tls(&self) -> Protection {
        let is_encrypted = |e: &EntryPoint| e.r#type == Type::Http3 || e.tls.as_ref().is_some_and(|tls| tls.enabled);
        let web = || self.entrypoints.iter().filter(|e| e.r#type != Type::Udp);
        let is_sent_on = self.config.tls.as_ref().is_some_and(|tls| tls.auto_redirect) && web().any(|e| is_encrypted(e));
        let reached: Vec<_> = web().filter(|e| !is_local(e)).collect();
        let plain: Vec<&str> = reached.iter().filter(|e| !is_sent_on && !is_encrypted(e)).map(|e| label(e)).collect();
        let (all, plain_count) = (share(reached.len()), share(plain.len()));
        let (credit, detail) = if reached.is_empty() {
            (1.0, "No HTTP entrypoint is reachable from another host.".to_owned())
        } else {
            let detail = format!("{} of {} reachable entrypoints encrypt.", reached.len() - plain.len(), reached.len());
            ((all - plain_count) / all, detail)
        };
        let detail = if plain.is_empty() { detail } else { format!("{detail} Plaintext: {}.", plain.join(", ")) };
        Protection { id: "tls", label: "TLS on reachable entrypoints", weight: 20, credit, detail }
    }

    fn management(&self) -> Protection {
        let (credit, detail) = if self.is_management_public {
            (0.0, "Public management is on: the admin API answers on every entrypoint.")
        } else if self.is_management_open {
            (0.5, "The management listener accepts connections from any address.")
        } else {
            (1.0, "The management API is served only on its own restricted listener.")
        };
        Protection { id: "management", label: "Management plane not exposed", weight: 20, credit, detail: detail.into() }
    }

    fn anomalies(&self) -> Protection {
        let (credit, detail) = match self.config.anomaly_detection.as_ref().filter(|a| a.enabled) {
            None => (0.0, "Off."),
            Some(a) if a.enable_brute_force_detection && a.enable_exploit_detection => {
                (1.0, "On: brute force and exploit probing are shunned.")
            }
            Some(_) => (0.5, "On, but not for all of brute force and exploit probing: who does that is not shunned."),
        };
        Protection { id: "anomaly", label: "Anomaly detection", weight: 10, credit, detail: detail.into() }
    }

    fn trail(&self) -> Protection {
        let (credit, detail) = match self.config.audit.as_ref().filter(|a| a.enabled) {
            None => (0.0, "Off: administrative actions are not recorded."),
            Some(audit) if !audit.sign_entries => (0.5, "On, entries unsigned: tampering cannot be detected."),
            Some(_) => (1.0, "On, entries signed."),
        };
        Protection { id: "audit", label: "Audit logging", weight: 10, credit, detail: detail.into() }
    }
}

/// The score these make, in percent.
pub fn score(protections: &[Protection]) -> f64 {
    protections.iter().map(|p| f64::from(p.weight) * p.credit).sum::<f64>().round()
}

fn share(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

fn is_stream(route: &Route) -> bool {
    matches!(protocol(route).as_str(), "tcp" | "udp")
}

fn label(entrypoint: &EntryPoint) -> &str {
    let name = entrypoint.name.trim();
    if name.is_empty() { &entrypoint.address } else { name }
}

/// Whether only this host reaches it.
fn is_local(entrypoint: &EntryPoint) -> bool {
    let is_here =
        |host: &str| host.eq_ignore_ascii_case("localhost") || host.parse().is_ok_and(|ip: std::net::IpAddr| ip.is_loopback());
    entrypoint::address(entrypoint).is_ok_and(|(host, _)| is_here(host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateon_proto::v1::{AuditConfig, TlsConfig, WafConfig};

    fn middleware(id: &str, kind: &str, config: &[(&str, &str)]) -> (String, Arc<Middleware>) {
        let config = config.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        (id.into(), Arc::new(Middleware { id: id.into(), r#type: kind.into(), config, ..Middleware::default() }))
    }

    fn route(id: &str, kind: &str, middlewares: &[&str]) -> Route {
        let middlewares = middlewares.iter().map(|m| (*m).to_owned()).collect();
        Route { id: id.into(), name: format!("The {id}"), r#type: kind.into(), middlewares, ..Route::default() }
    }

    fn entrypoint(address: &str, kind: Type, is_encrypted: bool) -> EntryPoint {
        let tls = is_encrypted.then(|| TlsConfig { enabled: true, ..TlsConfig::default() });
        EntryPoint { address: address.into(), r#type: kind, tls, ..EntryPoint::default() }
    }

    fn setup<'a>(config: &'a GlobalConfig, middlewares: &'a BTreeMap<String, Arc<Middleware>>, routes: &'a [Route]) -> Setup<'a> {
        Setup {
            config,
            firewall: config.waf.as_ref().and_then(|waf| Switches::of_gateway(waf, "standard")),
            routes: routes.iter().collect(),
            middlewares,
            entrypoints: Vec::new(),
            is_management_public: false,
            is_management_open: false,
        }
    }

    #[test]
    fn a_route_is_as_safe_as_the_firewall_in_front_of_it() {
        const OFF: [&str; 10] = ["sqli", "xss", "lfi", "rce", "php", "java", "nodejs", "scanner", "protocol", "wordpress"];
        let middlewares = BTreeMap::from([
            middleware("strict", "waf", &[("audit_only", "false")]),
            middleware("quiet", "waf", &[("audit_only", "true")]),
            middleware("bare", "waf", &OFF.map(|name| (name, "false"))),
            middleware("scan", "file_security", &[]),
            middleware("no scan", "file_security", &[("enable_signature_scan", "false")]),
            middleware("few", "inflightreq", &[("amount", "9")]),
            middleware("us", "ipfilter", &[("allow_list", "10.0.0.0/8")]),
        ]);
        let routes = [
            route("plain", "http", &["scan", "few"]),
            route("strict", "grpc", &["quiet", " strict", "no scan"]),
            route("quiet", "", &["quiet", "bare", "gone"]),
            route("bare", "graphql", &["bare"]),
            route("open", "TCP", &["strict"]),
            route("ours", "tcp", &["us"]),
            route("dns", "udp", &[]),
        ];
        let off = GlobalConfig::default();
        let here = setup(&off, &middlewares, &routes);
        let want =
            Coverage { total: 4, enforcing: 1, detecting: 1, off: 1, bare: 1, scanning: 1, limited: 1, ..Coverage::default() };
        assert_eq!(here.coverage(), want);
        let (spots, more) = here.blind_spots();
        let spots: Vec<_> = spots.iter().map(|s| (s.kind, s.route.as_ref().map_or("", |(id, _)| id))).collect();
        let want = [
            ("l4_open_to_all", "open"),
            ("l4_passthrough", "dns"),
            ("l4_passthrough", "open"),
            ("l4_passthrough", "ours"),
            ("waf_detect_only", "quiet"),
            ("waf_no_categories", "bare"),
            ("waf_off", "plain"),
            ("websocket_messages", ""),
        ];
        assert_eq!((spots.as_slice(), more), (&want[..], 0));
        assert!((here.firewall().credit - 0.375).abs() < 1e-9);

        // The gateway's guards what has none, and is what the others take
        // what they leave out from.
        let on = GlobalConfig { waf: Some(WafConfig { enabled: true, audit_only: true, ..WafConfig::default() }), ..off.clone() };
        let found = setup(&on, &middlewares, &routes).coverage();
        assert_eq!((found.enforcing, found.detecting, found.off, found.bare), (1, 2, 0, 1));
        assert!(setup(&on, &middlewares, &routes).firewall().detail.ends_with("does not look for: wordpress."));

        let many: Vec<Route> = (0..500).map(|i| route(&format!("r{i}"), "http", &[])).collect();
        let (spots, more) = setup(&off, &middlewares, &many).blind_spots();
        assert_eq!((spots.len(), more, spots.last().map(|s| s.kind)), (MOST, 301, Some("websocket_messages")));
    }

    #[test]
    fn the_score_is_what_the_settings_earn() {
        let middlewares = BTreeMap::new();
        let mut config = GlobalConfig::default();
        let (web, tls, inner) = (
            entrypoint(":80", Type::Http, false),
            entrypoint("0.0.0.0:443", Type::Http, true),
            entrypoint("127.0.0.1:81", Type::Tcp, false),
        );
        let dns = entrypoint(":53", Type::Udp, false);
        let percent = |config: &GlobalConfig, entrypoints: &[&EntryPoint], is_public, is_open| {
            let mut setup = setup(config, &middlewares, &[]);
            setup.entrypoints = entrypoints.to_vec();
            (setup.is_management_public, setup.is_management_open) = (is_public, is_open);
            score(&setup.protections())
        };
        let is = |a: f64, b: f64| assert!((a - b).abs() < 1e-9, "{a} is not {b}");
        is(percent(&config, &[], false, false), 40.0);
        is(percent(&config, &[&web, &tls, &inner, &dns], false, true), 20.0);
        is(percent(&config, &[&inner, &web], true, true), 0.0);
        config.tls = Some(TlsConfig { auto_redirect: true, ..TlsConfig::default() });
        is(percent(&config, &[&web, &tls], true, true), 20.0);
        is(percent(&config, &[&web], true, true), 0.0);
        config.waf = Some(WafConfig { enabled: true, ..WafConfig::default() });
        let of = config.anomaly_detection.get_or_insert_default();
        (of.enabled, of.enable_brute_force_detection) = (true, true);
        let half = percent(&config, &[], false, false);
        config.anomaly_detection.get_or_insert_default().enable_exploit_detection = true;
        assert!(percent(&config, &[], false, false) > half);
        config.audit = Some(AuditConfig { enabled: true, ..AuditConfig::default() });
        is(percent(&config, &[], false, false), 95.0);
        config.audit.get_or_insert_default().sign_entries = true;
        is(percent(&config, &[], false, false), 100.0);
    }
}
