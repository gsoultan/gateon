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
use crate::usecase::{Course, Drift, Filtering, HubCounts, Report, Sent as SentEvents, Taking, Telling, VERSION};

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

/// What is known only once it has happened, or only while there is a hub:
/// until then it is left out.
pub struct Known(Vec<(&'static str, String)>);

impl Known {
    /// Of these, those that are known.
    pub fn of(all: impl IntoIterator<Item = (&'static str, Option<String>)>) -> Self {
        Self(all.into_iter().filter_map(|(name, value)| Some((name, value?))).collect())
    }
}

/// An object, and what is known besides.
pub struct More<T>(pub T, pub Known);

impl<T: ToJson> ToJson for More<T> {
    fn write_json(&self, out: &mut Vec<u8>) {
        self.0.write_json(out);
        // Before the brace that ends it.
        out.pop();
        for (name, value) in &self.1.0 {
            out.push(b',');
            name.write_json(out);
            out.push(b':');
            value.write_json(out);
        }
        out.push(b'}');
    }
}

/// A Wardeon hub, and how it is told of events.
#[derive(ToJson)]
struct Hub {
    enabled: bool,
    #[json(rename = "queueSize")]
    room: usize,
    queued: usize,
    stats: Sent,
    blocking: More<Blocking>,
}

/// How many addresses the hub has had blocked.
#[derive(ToJson)]
struct Blocking {
    enabled: bool,
    standing: usize,
    blocked: u64,
    refused: u64,
}

/// What went wrong last and when, and under `name` when it last went well.
fn course(of: Course, name: &'static str) -> [(&'static str, Option<String>); 3] {
    [
        ("lastError", of.trouble.map(|(why, _)| why.to_owned())),
        ("lastErrorAt", of.trouble.map(|(_, at)| audit::written(at))),
        (name, of.well_at.map(audit::written)),
    ]
}

fn hub(telling: Telling, taking: Taking) -> More<Hub> {
    let Telling { hub, room, waiting, counts, course: how } = telling;
    let Taking { is_on, standing, blocked, refused, course: taken } = taking;
    let HubCounts { queued, sent, left_out, refused: rejected, failed } = counts;
    let of = Hub {
        enabled: hub.is_some(),
        room,
        queued: waiting,
        stats: Sent { enqueued: queued, shipped: sent, dropped: left_out, rejected, failures: failed },
        blocking: More(Blocking { enabled: is_on, standing, blocked, refused }, Known::of(course(taken, "lastAnswerAt"))),
    };
    let (url, sender) = hub.map(|hub| (hub.url, hub.sender)).unzip();
    More(of, Known::of([("url", url), ("sender", sender)].into_iter().chain(course(how, "lastShippedAt"))))
}

/// The files that are watched.
#[derive(ToJson)]
struct Watching {
    enabled: bool,
    #[json(rename = "watchedPaths")]
    paths: Vec<String>,
    #[json(rename = "baselineFiles")]
    files: u64,
    #[json(rename = "totalDrift")]
    changes: u64,
    #[json(rename = "recentEvents")]
    last: Vec<Changed>,
}

#[derive(ToJson)]
struct Changed {
    path: String,
    change: &'static str,
    #[json(rename = "detectedAt")]
    at: String,
}

fn watching(control: &crate::usecase::Control) -> Option<More<Watching>> {
    let (paths, watch) = control.watched_files()?;
    let told = |one: Drift| Changed { path: one.path.display().to_string(), change: one.change, at: audit::written(one.at) };
    let of = Watching {
        enabled: true,
        paths: paths.map(|path| path.display().to_string()).collect(),
        files: watch.files as u64,
        changes: watch.changes,
        last: watch.last.into_iter().map(told).collect(),
    };
    Some(More(of, Known::of([("lastScan", (watch.at > 0).then(|| audit::written(watch.at)))])))
}

#[derive(ToJson)]
struct Kernel {
    enabled: bool,
    attached: bool,
    #[json(rename = "shunnedIps")]
    shunned: usize,
}

fn kernel(of: Filtering) -> More<Kernel> {
    let (interface, mode) = of.place.map(|place| (place.interface, place.mode.to_owned())).unzip();
    let known = Known::of([("interface", interface.clone()), ("attachMode", mode)]);
    More(Kernel { enabled: of.is_wanted, attached: interface.is_some(), shunned: of.blocked }, known)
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
    wardeon: More<Hub>,
    ebpf: More<Kernel>,
    score: Score,
    #[json(rename = "blindSpots")]
    blind: Blind,
}

fn posture(
    report: Report,
    config: &v1::GlobalConfig,
    has_clamav: bool,
    (siem, wardeon, ebpf): (Shipper, More<Hub>, More<Kernel>),
) -> Posture {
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
            // They are in the database, where the dashboard writes them.
            has_own_rules: false,
        },
        clamav: Scanner { enabled: waf.is_some_and(|waf| waf.malware_detection), installed: has_clamav },
        // They come with the firewall that compares uploads with them.
        signatures: Signatures { enabled: scanning > 0, routes: scanning, rules: 0 },
        siem,
        wardeon,
        ebpf,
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
        let (report, filter) = at.run(|c| Ok((c.posture()?, c.filtering()))).await?;
        let mut told = to_vec(&posture(
            report,
            &config,
            at.control.is_clamav_there(),
            (
                at.control.sent_events().map(Shipper::from).unwrap_or_default(),
                hub(at.control.hub_telling(), at.control.hub_taking()),
                kernel(filter),
            ),
        ));
        if let Some(watching) = watching(&at.control) {
            told.pop();
            told.extend_from_slice(b",\"fim\":");
            watching.write_json(&mut told);
            told.push(b'}');
        }
        Ok(told)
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

    #[test]
    fn a_filter_shows_where_it_is_and_whom_it_blocks() {
        let text = |of: Filtering| String::from_utf8(to_vec(&kernel(of))).unwrap_or_default();
        assert_eq!(text(Filtering::default()), r#"{"enabled":false,"attached":false,"shunnedIps":0}"#);
        let place = crate::data::kernel::Place { interface: "ens5".into(), index: 2, mode: "native" };
        let attached = Filtering { is_wanted: true, place: Some(place), blocked: 3, ..Filtering::default() };
        let all = r#"{"enabled":true,"attached":true,"shunnedIps":3,"interface":"ens5","attachMode":"native"}"#;
        assert_eq!(text(attached), all);
    }

    #[test]
    fn a_hub_shows_what_has_happened_and_no_more() {
        let text = |hub: &More<Hub>| String::from_utf8(to_vec(hub)).unwrap_or_default();
        let nothing = hub(Telling { room: 512, ..Telling::default() }, Taking::default());
        let counts = r#""stats":{"enqueued":0,"shipped":0,"dropped":0,"rejected":0,"failures":0}"#;
        let blocking = r#""blocking":{"enabled":false,"standing":0,"blocked":0,"refused":0"#;
        assert_eq!(text(&nothing), format!(r#"{{"enabled":false,"queueSize":512,"queued":0,{counts},{blocking}}}}}"#));
        let config =
            v1::WardeonConfig { enabled: true, url: "https://hub.example".into(), token: "s3cr3t".into(), ..<_>::default() };
        let telling = Telling {
            hub: crate::domain::hub::Hub::of(Some(&config), "gw"),
            course: Course { trouble: Some(("It is away.", 0)), well_at: None },
            ..Telling::default()
        };
        let taking = Taking { course: Course { trouble: None, well_at: Some(1_000_000) }, ..Taking::default() };
        let all = text(&hub(telling, taking));
        assert!(all.contains(r#""refused":0,"lastAnswerAt":"1970-01-01T00:00:01"#), "{all}");
        let end =
            r#""url":"https://hub.example","sender":"gateon@gw","lastError":"It is away.","lastErrorAt":"1970-01-01T00:00:00"#;
        assert!(all.contains(end) && !all.contains("lastShippedAt") && !all.contains("s3cr3t"), "{all}");
    }
}
