// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether everything does what it was set up to do.

use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::v1;
use kinetio_http::json::{ToJson, to_vec};

use super::api::{Access, Api, At, json, nothing};
use super::watch;
use crate::config::EventEnv;
use crate::domain::audit;
use crate::domain::posture::{Coverage, Protection, Spot, score};
use crate::domain::role::{Action, Resource};
use crate::usecase::{Report, Sent as SentEvents, VERSION};

const READ: Access = Access::Role(Action::Read, Resource::Diagnostics);

/// How often who watches is told how everything is.
const TICK: Duration = Duration::from_secs(5);

#[derive(ToJson)]
struct Problem {
    #[json(rename = "routeId")]
    route: String,
    #[json(rename = "route")]
    name: String,
    kind: &'static str,
    reason: String,
}

#[derive(ToJson)]
struct Routes {
    total: u32,
    enforcing: u32,
    detecting: u32,
    unprotected: u32,
    #[json(rename = "signatureScanning")]
    scanning: u32,
    #[json(rename = "botManagement")]
    bots: u32,
    #[json(rename = "rateLimited")]
    limited: u32,
    #[json(rename = "categoriesOff")]
    bare: u32,
}

#[derive(ToJson)]
struct Firewall {
    enabled: bool,
    mode: &'static str,
    routes: Routes,
    #[json(rename = "customRulesFromDisk")]
    has_own_rules: bool,
}

#[derive(ToJson)]
struct Scanner {
    enabled: bool,
    installed: bool,
}

#[derive(ToJson)]
struct Signatures {
    enabled: bool,
    routes: u32,
    #[json(rename = "ruleCount")]
    rules: u32,
}

#[derive(Default, ToJson)]
struct Shipped {
    enqueued: u64,
    shipped: u64,
    dropped: u64,
    errors: u64,
}

#[derive(ToJson)]
struct Shipping {
    enabled: bool,
    endpoint: String,
    format: &'static str,
    transport: String,
    #[json(rename = "queueSize")]
    room: usize,
    stats: Shipped,
}

#[derive(Default, ToJson)]
struct Sent {
    enqueued: u64,
    shipped: u64,
    dropped: u64,
    rejected: u64,
    failures: u64,
}

/// The sending of events; where there is none, nothing is said of it.
#[derive(Default)]
struct Shipper(Option<Shipping>);

impl ToJson for Shipper {
    fn write_json(&self, out: &mut Vec<u8>) {
        if let Some(of) = &self.0 {
            return of.write_json(out);
        }
        out.extend_from_slice(b"{\"enabled\":false,\"stats\":");
        Shipped::default().write_json(out);
        out.push(b'}');
    }
}

impl From<(&EventEnv, SentEvents)> for Shipper {
    fn from((env, sent): (&EventEnv, SentEvents)) -> Self {
        Self(Some(Shipping {
            enabled: true,
            endpoint: env.shown(),
            format: env.format.name(),
            transport: env.way.clone(),
            room: env.room,
            stats: Shipped { enqueued: sent.queued, shipped: sent.sent, dropped: sent.left_out, errors: sent.failed },
        }))
    }
}

/// Off until there are events to send.
#[derive(Default, ToJson)]
struct Hub {
    enabled: bool,
    #[json(rename = "queueSize")]
    room: u32,
    queued: u32,
    stats: Sent,
    blocking: Blocking,
}

/// How many addresses the hub has had blocked: none while nobody asks it.
#[derive(Default, ToJson)]
struct Blocking {
    enabled: bool,
    standing: u32,
    blocked: u32,
    refused: u32,
}

#[derive(ToJson)]
struct Kernel {
    enabled: bool,
    attached: bool,
    #[json(rename = "shunnedIps")]
    shunned: u32,
}

#[derive(ToJson)]
struct Control {
    id: &'static str,
    label: &'static str,
    weight: u32,
    state: &'static str,
    credit: f64,
    detail: String,
}

impl From<Protection> for Control {
    fn from(of: Protection) -> Self {
        let state = match of.credit {
            credit if credit >= 1.0 => "on",
            credit if credit <= 0.0 => "off",
            _ => "partial",
        };
        Self { id: of.id, label: of.label, weight: of.weight, state, credit: of.credit, detail: of.detail }
    }
}

#[derive(ToJson)]
struct Score {
    percent: f64,
    controls: Vec<Control>,
}

/// Places the firewall does not see, and how many are not listed.
struct Blind(Vec<Spot>, usize);

impl ToJson for Blind {
    fn write_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"spots\":[");
        for (i, spot) in self.0.iter().enumerate() {
            out.extend_from_slice(if i == 0 { b"{\"kind\":" } else { b",{\"kind\":" });
            spot.kind.write_json(out);
            if let Some((route, name)) = &spot.route {
                out.extend_from_slice(b",\"route\":");
                route.write_json(out);
                out.extend_from_slice(b",\"name\":");
                name.write_json(out);
            }
            out.push(b'}');
        }
        out.push(b']');
        if self.1 > 0 {
            out.extend_from_slice(format!(",\"omitted\":{}", self.1).as_bytes());
        }
        out.push(b'}');
    }
}

#[derive(ToJson)]
struct Posture {
    version: &'static str,
    #[json(rename = "generatedAt")]
    at: String,
    waf: Firewall,
    clamav: Scanner,
    signatures: Signatures,
    siem: Shipper,
    wardeon: Hub,
    ebpf: Kernel,
    score: Score,
    #[json(rename = "blindSpots")]
    blind: Blind,
}

fn posture(report: Report, config: &v1::GlobalConfig, has_clamav: bool, siem: Shipper) -> Posture {
    let Coverage { total, enforcing, detecting, off, bare, scanning, bots, limited } = report.routes;
    let waf = config.waf.as_ref();
    let enabled = waf.is_some_and(|waf| waf.enabled);
    Posture {
        version: VERSION,
        at: audit::written(audit::now()),
        waf: Firewall {
            enabled,
            mode: report.firewall.name(),
            routes: Routes { total, enforcing, detecting, unprotected: off, scanning, bots, limited, bare },
            has_own_rules: enabled && waf.is_some_and(|waf| waf.auto_update_rules),
        },
        clamav: Scanner { enabled: waf.is_some_and(|waf| waf.malware_detection), installed: has_clamav },
        // They come with the firewall that compares uploads with them.
        signatures: Signatures { enabled: scanning > 0, routes: scanning, rules: 0 },
        siem,
        wardeon: Hub::default(),
        ebpf: Kernel { enabled: config.ebpf.as_ref().is_some_and(|e| e.enabled), attached: false, shunned: 0 },
        score: Score { percent: score(&report.protections), controls: report.protections.into_iter().map(Into::into).collect() },
        blind: Blind(report.blind, report.more_blind),
    }
}

/// Binds them.
pub fn bind(api: &mut Api) {
    api.op("GetDiagnostics", READ)
        .rest("GET /v1/diagnostics", nothing)
        .run(async |at: At, _: v1::GetDiagnosticsRequest| at.run(|c| Ok(c.diagnostics())).await);
    watch::bind(
        api,
        "GET /v1/diagnostics/watch",
        (Action::Read, Resource::Diagnostics),
        TICK,
        |_| (),
        |control, ()| {
            let json = gateon_proto::json::encode(&control.diagnostics()).ok();
            json.and_then(|json| String::from_utf8(json).ok()).into_iter().collect()
        },
    );
    api.op("ValidateCORS", READ)
        .rest("POST /v1/diagnostics/cors-validator", json)
        .run(async |at: At, asked: v1::ValidateCORSRequest| at.run(move |c| Ok(c.check_cors(&asked))).await);
    api.op("GetSecurityPosture", READ).rest("GET /v1/security/posture", nothing).run_json(async |at: At, (): ()| {
        let config = at.control.config();
        let report = at.run(|c| c.posture()).await?;
        Ok(to_vec(&posture(
            report,
            &config,
            at.control.is_clamav_there(),
            at.control.sent_events().map(Shipper::from).unwrap_or_default(),
        )))
    });
    let routes = Access::Role(Action::Read, Resource::Routes);
    api.op("ListRouteProblems", routes).rest("GET /v1/routes/problems", nothing).run_json(problems);
}

async fn problems(at: At, (): ()) -> Result<Vec<u8>, Error> {
    let study = at.run(|c| Ok(c.study())).await?;
    let problems = study.problems.iter().cloned();
    let problems: Vec<_> = problems.map(|p| Problem { route: p.route, name: p.name, kind: p.kind, reason: p.reason }).collect();
    Ok(to_vec(&problems))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_that_is_everywhere_names_no_route() {
        let spot = |kind, route| Spot { kind, route };
        let spots = vec![spot("waf_off", Some(("a".into(), "A \"b\"".into()))), spot("websocket_messages", None)];
        let text = |blind: &Blind| String::from_utf8(to_vec(blind)).unwrap_or_default();
        let all = r#"{"spots":[{"kind":"waf_off","route":"a","name":"A \"b\""},{"kind":"websocket_messages"}]}"#;
        assert_eq!(text(&Blind(spots, 0)), all);
        assert_eq!(text(&Blind(Vec::new(), 3)), r#"{"spots":[],"omitted":3}"#);
    }
}
