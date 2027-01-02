// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How much is going on, in numbers, and the traces behind them.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use gateon_proto::v1;
use kinetio_http::json::{ToJson, to_string, to_vec};

use super::accounts::id;
use super::api::{Access, Api, At, nothing, number, text};
use super::crowd::{HostLately, OfClient, OfCountry, OfHost, OfPath};
use super::findings::Sighted;
use super::flow::{self, Flow, Funnel, Middlewares, Routed};
use super::{parcel, watch};
use crate::domain::audit;
use crate::domain::cause::Cause;
use crate::domain::ranked::Sums;
use crate::domain::role::{Action, Resource};
use crate::usecase::{Aim, Control, Expiry, Measures, VERSION};

const READ: Access = Access::Role(Action::Read, Resource::Diagnostics);
/// How often those who watch get the numbers.
const TICK: Duration = Duration::from_secs(5);
/// How often they are told what somebody did.
const SOON: Duration = Duration::from_millis(500);

#[expect(clippy::cast_precision_loss, reason = "shown with two digits")]
fn gigabytes(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

/// One target of a route, as the page of routes shows it.
#[derive(ToJson)]
struct Target {
    url: String,
    alive: bool,
    #[json(rename = "circuitState")]
    circuit: &'static str,
    #[json(rename = "requestCount")]
    requests: u64,
    #[json(rename = "errorCount")]
    errors: u64,
    #[json(rename = "avgLatencyMs")]
    millis: u64,
    #[json(rename = "avgLatencyUs")]
    micros: u64,
    #[json(rename = "activeConn")]
    connections: u32,
}

impl From<Aim> for Target {
    fn from(aim: Aim) -> Self {
        let circuit = if aim.is_alive { "CLOSED" } else { "OPEN" };
        Self {
            url: aim.url,
            alive: aim.is_alive,
            circuit,
            requests: aim.requests,
            errors: aim.errors,
            millis: aim.micros / 1000,
            micros: aim.micros,
            connections: aim.open,
        }
    }
}

/// Members in the order of their names.
pub struct Keyed<T>(pub BTreeMap<String, T>);

impl<T: ToJson> ToJson for Keyed<T> {
    fn write_json(&self, out: &mut Vec<u8>) {
        out.push(b'{');
        for (i, (key, value)) in self.0.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            key.write_json(out);
            out.push(b':');
            value.write_json(out);
        }
        out.push(b'}');
    }
}

fn keyed<const N: usize>(counts: [(&str, u64); N]) -> Keyed<u64> {
    Keyed(counts.map(|(name, count)| (name.to_owned(), count)).into())
}

#[derive(ToJson)]
struct Limits {
    rate_limit_rejected: Keyed<u64>,
    inflight_rejected: Keyed<u64>,
    buffering_rejected: Keyed<u64>,
}

/// The numbers at the top of the dashboard.
#[derive(ToJson)]
struct Totals {
    total_requests: u64,
    requests_per_second: f64,
    total_bandwidth_bytes: u64,
    total_errors: u64,
    active_connections: u64,
    open_circuits: usize,
    half_open_circuits: u64,
    healthy_targets: usize,
    total_targets: usize,
    cpu_usage: f64,
    memory_usage: f64,
}

/// How many targets there are, and how many of them get requests.
fn counted(aims: &BTreeMap<String, Vec<Aim>>) -> (usize, usize) {
    let all = || aims.values().flatten();
    (all().count(), all().filter(|aim| aim.is_alive).count())
}

impl Totals {
    fn of(of: &Measures, pace: impl FnOnce(u64) -> f64) -> Self {
        let (total_targets, healthy_targets) = counted(&of.aims);
        let (flow, (open, half_open_circuits)) = (Flow::from(&*of.plan), flow::breakers(&of.plan));
        Self {
            total_requests: flow.requests,
            requests_per_second: pace(flow.requests),
            total_bandwidth_bytes: flow.taken + flow.sent,
            total_errors: flow.errors,
            active_connections: flow::connections(&of.plan),
            half_open_circuits,
            open_circuits: total_targets - healthy_targets + open,
            healthy_targets,
            total_targets,
            cpu_usage: of.usage.cpu_percent,
            memory_usage: of.usage.memory_percent,
        }
    }
}

#[derive(ToJson)]
struct Golden {
    #[json(rename = "requestsTotal")]
    requests: u64,
    #[json(rename = "errorsTotal")]
    errors: u64,
    #[json(rename = "errorRate")]
    error_rate: f64,
    #[json(rename = "avgLatencyMs")]
    average: f64,
    #[json(rename = "p50LatencyMs")]
    p50: f64,
    #[json(rename = "p95LatencyMs")]
    p95: f64,
    #[json(rename = "p99LatencyMs")]
    p99: f64,
    #[json(rename = "inFlightTotal")]
    in_flight: u64,
    #[json(rename = "bytesInTotal")]
    bytes_in: u64,
    #[json(rename = "bytesOutTotal")]
    bytes_out: u64,
    #[json(rename = "activeConnTotal")]
    connections: u64,
    #[json(rename = "requestsToday")]
    requests_today: u64,
    #[json(rename = "bytesToday")]
    bytes_today: u64,
    #[json(rename = "openCircuits")]
    open: usize,
    #[json(rename = "halfOpenCircuits")]
    half_open: u64,
    #[json(rename = "healthyTargets")]
    healthy: usize,
    #[json(rename = "totalTargets")]
    targets: usize,
}

/// A name and how often it was there.
#[derive(ToJson)]
pub struct Labeled {
    /// The name.
    pub label: String,
    /// How often.
    pub value: i64,
}

/// The same of a client, and whose network it is in.
#[derive(ToJson)]
struct Owned {
    label: String,
    value: i64,
    #[json(rename = "subtext")]
    owner: String,
}

/// How many requests or findings there were in an hour.
#[derive(ToJson)]
struct Sample {
    /// Its start, in milliseconds.
    ts: i64,
    #[json(rename = "requests")]
    hits: u64,
    bytes: u64,
}

#[derive(ToJson)]
struct Security {
    #[json(rename = "topThreatSources")]
    clients: Vec<Owned>,
    #[json(rename = "topThreatTypes")]
    kinds: Vec<Labeled>,
    #[json(rename = "threatsByCountry")]
    countries: Vec<Labeled>,
    #[json(rename = "attackTrend")]
    trend: Vec<Sample>,
    #[json(rename = "recentAnomalies")]
    newest: Vec<Sighted>,
    #[json(rename = "totalAnomalies")]
    found: i64,
    #[json(rename = "activeThreats")]
    active: i64,
    #[json(rename = "mitigatedToday")]
    stopped_today: i64,
    #[json(rename = "globalThreatScore")]
    score: f64,
    /// Who sent the most packets, which only the kernel counts.
    #[json(rename = "ebpfTopIPs")]
    busiest: Vec<Sender>,
}

#[derive(ToJson)]
struct Sender {
    ip: String,
    count: u64,
}

impl From<&Control> for Security {
    fn from(control: &Control) -> Self {
        let numbers = control.threat_numbers();
        let totals = &numbers.totals;
        let labeled = |of: &[(String, i64)]| {
            of.iter().map(|(label, value)| Labeled { label: label.clone(), value: *value }).collect::<Vec<_>>()
        };
        Self {
            clients: labeled(&totals.clients)
                .into_iter()
                .zip(&numbers.owners)
                .map(|(of, owner)| Owned { label: of.label, value: of.value, owner: owner.clone() })
                .collect(),
            kinds: labeled(&totals.kinds),
            countries: labeled(&totals.countries),
            trend: totals
                .hours
                .iter()
                .map(|(start, hits)| Sample { ts: start * 1_000, hits: u64::try_from(*hits).unwrap_or(0), bytes: 0 })
                .collect(),
            newest: numbers.newest.iter().map(Sighted::from).collect(),
            found: totals.all,
            active: totals.since.0,
            stopped_today: totals.since.1,
            score: totals.score,
            busiest: control.busiest().into_iter().map(|(ip, count)| Sender { ip: ip.to_string(), count }).collect(),
        }
    }
}

#[derive(ToJson)]
struct Ending {
    domain: String,
    #[json(rename = "certName")]
    name: String,
    #[json(rename = "expiryEpoch")]
    at: i64,
    #[json(rename = "daysRemaining")]
    days: f64,
}

#[expect(clippy::cast_precision_loss, reason = "days until then")]
fn ending(expiry: &Expiry) -> Ending {
    let left = expiry.at - audit::now() / 1_000_000;
    Ending { domain: expiry.domain.clone(), name: expiry.name.clone(), at: expiry.at, days: left as f64 / 86_400.0 }
}

#[derive(ToJson)]
struct Aimed {
    route: String,
    target: String,
    healthy: bool,
    #[json(rename = "activeConn")]
    connections: u32,
}

#[derive(ToJson)]
struct Machine {
    #[json(rename = "uptimeSeconds")]
    uptime: f64,
    /// The dashboard's name for what runs at once: threads.
    goroutines: u64,
    #[json(rename = "memoryAllocBytes")]
    memory: u64,
    #[json(rename = "memorySysBytes")]
    memory_held: u64,
    #[json(rename = "cpuUsagePercent")]
    cpu: f64,
    #[json(rename = "memoryUsagePercent")]
    memory_percent: f64,
    #[json(rename = "cpuCores")]
    cores: usize,
    #[json(rename = "memoryTotalGB")]
    memory_total: f64,
    #[json(rename = "storageUsageGB")]
    disk_used: f64,
    #[json(rename = "storageTotalGB")]
    disk_total: f64,
    #[json(rename = "storageUsagePercent")]
    disk_percent: f64,
    status: &'static str,
    version: &'static str,
    #[json(rename = "titanEnabled")]
    titan: bool,
    #[json(rename = "neuralSentinelEnabled")]
    sentinel: bool,
    #[json(rename = "graphIntelligenceEnabled")]
    graph: bool,
    #[json(rename = "predictiveAiEnabled")]
    predictive: bool,
    #[json(rename = "pqcEnabled")]
    post_quantum: bool,
    #[json(rename = "tpmEnabled")]
    tpm: bool,
    #[json(rename = "resourceGovernorEnabled")]
    governor: bool,
}

impl From<&Measures> for Machine {
    fn from(of: &Measures) -> Self {
        let usage = of.usage;
        let (disk_used, disk_total) = (gigabytes(usage.disk_used), gigabytes(usage.disk_total));
        Self {
            uptime: of.uptime,
            goroutines: usage.threads,
            memory: usage.resident,
            memory_held: usage.resident,
            cpu: usage.cpu_percent,
            memory_percent: usage.memory_percent,
            cores: std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
            memory_total: gigabytes(usage.memory_total),
            disk_used,
            disk_total,
            disk_percent: if disk_total > 0.0 { disk_used * 100.0 / disk_total } else { 0.0 },
            status: "running",
            version: VERSION,
            titan: false,
            sentinel: false,
            graph: false,
            predictive: false,
            post_quantum: Control::is_post_quantum(),
            tpm: false,
            governor: false,
        }
    }
}

impl Golden {
    fn of(of: &Measures, today: Sums) -> Self {
        let (targets, healthy) = counted(&of.aims);
        let (flow, (open, half_open)) = (Flow::from(&*of.plan), flow::breakers(&of.plan));
        Self {
            requests: flow.requests,
            errors: flow.errors,
            error_rate: flow.error_rate(),
            average: flow.took.average(),
            p50: flow.took.share(0.5),
            p95: flow.took.share(0.95),
            p99: flow.took.share(0.99),
            in_flight: flow.running,
            bytes_in: flow.taken,
            bytes_out: flow.sent,
            connections: flow::connections(&of.plan),
            requests_today: today.requests,
            bytes_today: today.bytes(),
            open: targets - healthy + open,
            half_open,
            healthy,
            targets,
        }
    }
}

/// Everything the dashboard draws.
#[derive(ToJson)]
struct Snapshot {
    #[json(rename = "goldenSignals")]
    golden: Golden,
    #[json(rename = "routeMetrics")]
    routes: Vec<Routed>,
    middleware: Middlewares,
    #[json(rename = "protocolMetrics")]
    protocols: Vec<Labeled>,
    #[json(rename = "mitigationFunnel")]
    funnel: Funnel,
    #[json(rename = "tlsCertificates")]
    certificates: Vec<Ending>,
    targets: Vec<Aimed>,
    #[json(rename = "activeSuspiciousSessions")]
    suspicious: u64,
    #[json(rename = "activeUnverifiedClients")]
    unverified: u64,
    #[json(rename = "activeAnomalyScoreAverage")]
    average_score: f64,
    system: Machine,
    security: Security,
    #[json(rename = "ipMetrics")]
    clients: Vec<OfClient>,
    #[json(rename = "countryMetrics")]
    countries: Vec<OfCountry>,
    #[json(rename = "domainMetrics")]
    hosts: Vec<OfHost>,
    /// The dashboard has two names for the last 24 hours.
    #[json(rename = "hourlyDomainMetrics")]
    lately: Vec<HostLately>,
    #[json(rename = "domainStatsRolling24h")]
    last_day: Vec<HostLately>,
    #[json(rename = "trafficHistory")]
    history: Vec<Sample>,
}

fn snapshot(control: &Control) -> Snapshot {
    let (of, crowd) = (control.measures(), control.crowd());
    let aimed = |(route, aims): (&String, &Vec<Aim>)| {
        let one =
            |aim: &Aim| Aimed { route: route.clone(), target: aim.url.clone(), healthy: aim.is_alive, connections: aim.open };
        aims.iter().map(one).collect::<Vec<_>>()
    };
    Snapshot {
        golden: Golden::of(&of, crowd.today),
        routes: flow::routed(&of.plan),
        middleware: Middlewares::from(&of),
        protocols: flow::protocols(&of.plan),
        funnel: Funnel::from(&of),
        certificates: of.expiries.iter().map(ending).collect(),
        targets: of.aims.iter().flat_map(aimed).collect(),
        suspicious: 0,
        unverified: 0,
        average_score: 0.0,
        system: Machine::from(&of),
        security: Security::from(control),
        clients: crowd.clients.iter().map(OfClient::from).collect(),
        countries: crowd.countries.iter().map(OfCountry::from).collect(),
        hosts: crowd.hosts.iter().map(OfHost::from).collect(),
        lately: crowd.hosts_lately.iter().map(HostLately::from).collect(),
        last_day: crowd.hosts_lately.iter().map(HostLately::from).collect(),
        history: crowd.hours.iter().map(|(at, of)| Sample { ts: at * 1_000, hits: of.requests, bytes: of.bytes() }).collect(),
    }
}

/// Binds them.
pub fn bind(api: &mut Api) {
    numbers(api);
    watched(api);
    traces(api);
    let routes = Access::Role(Action::Read, Resource::Routes);
    api.op("ListRouteStats", routes).rest("GET /v1/routes/stats", nothing).run_json(async |at: At, (): ()| {
        let aims = at.run(|c| Ok(c.aims())).await?;
        let shown = aims.into_iter().map(|(route, aims)| (route, aims.into_iter().map(Target::from).collect::<Vec<_>>()));
        Ok(to_vec(&Keyed(shown.collect())))
    });
    api.op("GetRouteStats", routes).rest("GET /v1/routes/{id}/stats", id).run_json(async |at: At, id: String| {
        let aims = at.run(move |c| Ok(c.aims().remove(&id))).await?;
        Ok(to_vec(&aims.unwrap_or_default().into_iter().map(Target::from).collect::<Vec<_>>()))
    });
}

fn numbers(api: &mut Api) {
    api.op("GetTotals", READ)
        .rest("GET /v1/diag/agg-stats", nothing)
        .run_json(async |at: At, (): ()| at.run(|c| Ok(to_vec(&Totals::of(&c.measures(), |n| c.pace(n))))).await);
    api.op("GetLimitStats", READ).rest("GET /v1/diag/limit-stats", nothing).run_json(async |at: At, (): ()| {
        let plan = at.control.plan();
        let of = |cause| flow::refused_for(&plan, cause);
        Ok(to_vec(&Limits {
            rate_limit_rejected: keyed([("local", of(Cause::Rate)), ("redis", of(Cause::SharedRate))]),
            inflight_rejected: keyed([
                ("max_connections", of(Cause::Crowd) + of(Cause::Full)),
                ("max_connections_per_ip", of(Cause::Client)),
            ]),
            buffering_rejected: keyed([("max_request_body_bytes", of(Cause::Large))]),
        }))
    });
    api.op("ListBreakerEvents", READ)
        .rest("GET /v1/diag/circuit-breaker/events", nothing)
        .run_json(async |at: At, (): ()| at.run(|c| Ok(to_vec(&c.traffic_events()))).await);
    api.op("ListPathStats", READ).rest("GET /v1/diag/path-stats", |input| Ok(number(input, "days"))).run_json(
        async |at: At, days: i32| at.run(move |c| Ok(to_vec(&c.paths(days)?.iter().map(OfPath::from).collect::<Vec<_>>()))).await,
    );
    api.op("GetMetrics", READ)
        .rest("GET /v1/diag/metrics", nothing)
        .run_json(async |at: At, (): ()| at.run(|c| Ok(to_vec(&snapshot(c)))).await);
}

/// What one who watches everything was told last.
struct Seen {
    entry: u64,
    finding: u64,
    numbers: Option<Instant>,
}

fn told(control: &Control, seen: &mut Seen) -> Vec<String> {
    let (new, latest) = control.trail().since(seen.entry);
    seen.entry = latest;
    let mut told: Vec<String> = new.iter().map(|entry| event("audit", &to_string(&**entry))).collect();
    let (new, latest) = control.found_since(seen.finding);
    seen.finding = latest;
    let found = new.iter().filter_map(|one| gateon_proto::json::encode(&one.told(one.is_blocked())).ok());
    told.extend(found.map(|text| event("threat", &String::from_utf8_lossy(&text))));
    if seen.numbers.is_none_or(|at| at.elapsed() >= TICK) {
        seen.numbers = Some(Instant::now());
        told.push(event("metrics", &to_string(&snapshot(control))));
    }
    told
}

fn event(kind: &str, data: &str) -> String {
    format!("{{\"type\":\"{kind}\",\"data\":{data}}}")
}

fn watched(api: &mut Api) {
    let right = (Action::Read, Resource::Diagnostics);
    watch::bind(
        api,
        "GET /v1/watch",
        right,
        SOON,
        |control: &Control| Seen { entry: control.trail().latest(), finding: control.latest_found(), numbers: None },
        told,
    );
    let numbers = |control: &Control, (): &mut ()| vec![to_string(&snapshot(control))];
    watch::bind(api, "GET /v1/diag/metrics/watch", right, TICK, |_| (), numbers);
}

fn traces(api: &mut Api) {
    api.op("ListTraces", READ)
        .rest("GET /v1/traces", |input| {
            Ok(v1::ListTracesRequest { limit: number(input, "limit"), summary: text(input, "summary") == "true" })
        })
        .run(async |at: At, asked: v1::ListTracesRequest| at.run(move |c| c.last_traces(&asked)).await);
    api.op("GetTrace", READ)
        .rest("GET /v1/traces/detail", |input| {
            Ok(v1::GetTraceRequest { id: text(input, "id"), timestamp: text(input, "timestamp") })
        })
        .run(async |at: At, asked: v1::GetTraceRequest| at.run(move |c| c.trace(&asked)).await);
    api.op("QueryTraces", READ).run(async |at: At, asked: v1::QueryTracesRequest| at.run(move |c| c.traces_of(&asked)).await);
    api.op("ListTraceArchives", READ)
        .run(async |at: At, asked: v1::ListTraceArchivesRequest| at.run(move |c| c.trace_archives(&asked)).await);
    parcel::bind(api);
}
