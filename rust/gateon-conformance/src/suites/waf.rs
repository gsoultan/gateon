// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the WAF lets through and what it refuses, over the network: the
//! repository's corpus of ordinary traffic, and the attacks in
//! `surface/attacks.jsonl`, at every paranoia level.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Map, Value, json};

use super::Run;
use crate::Result;
use crate::gateway::{Config, Gateway, free_ports};
use crate::http::{Request, Target};
use crate::origin::Origin;
use crate::traffic::{entrypoint, push, service};

const ATTACKS: &str = include_str!("../../surface/attacks.jsonl");
/// The host the corpus is written for.
const HOST: &str = "app.example.com";
const BROWSER: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
const LEVELS: [u8; 4] = [1, 2, 3, 4];
/// Requests in flight at once.
const LANES: usize = 8;

/// One request to judge.
struct Sample {
    name: String,
    request: Request,
    /// The middleware settings that are the sample's own.
    settings: BTreeMap<&'static str, String>,
    /// Levels at which a refusal is known, and recorded in the corpus.
    known: Vec<String>,
}

/// Runs it.
pub fn run(run: &mut Run<'_>) -> Result<()> {
    let benign = benign()?;
    let attacks = attacks()?;
    run.claim(benign.len() > 350, || format!("only {} samples of ordinary traffic were found", benign.len()));
    let verdicts = judge(run.binary, &benign)?;
    for (sample, verdicts) in benign.iter().zip(&verdicts) {
        // The levels a deployment is told it can run at.
        for (level, verdict) in verdicts.iter().take(2) {
            let known = sample.known.contains(level);
            run.claim(known || verdict == "passed", || {
                format!("level {level}: {} is ordinary traffic and was {verdict}", sample.name)
            });
        }
        run.records.add(format!("ordinary: {}", sample.name), json!(verdicts))?;
    }
    let verdicts = judge(run.binary, &attacks)?;
    for (sample, verdicts) in attacks.iter().zip(&verdicts) {
        for (level, verdict) in verdicts {
            let known = sample.known.contains(level);
            run.claim(known || verdict != "passed", || format!("level {level}: {} is an attack and was {verdict}", sample.name));
        }
        run.records.add(format!("attack: {}", sample.name), json!(verdicts))?;
    }
    Ok(())
}

/// Every sample's verdict by level.
fn judge(binary: &Path, samples: &[Sample]) -> Result<Vec<BTreeMap<String, String>>> {
    let origin = Origin::start("app")?;
    let mut kinds: Vec<&BTreeMap<_, _>> = samples.iter().map(|s| &s.settings).collect();
    kinds.sort();
    kinds.dedup();
    // An entrypoint per kind and level, as the corpus is written for one host.
    let ports = free_ports::<8>()?;
    let mut config = Config { services: json!([service("app", &[origin.port])]), ..Config::default() };
    let mut listeners = Vec::new();
    let mut free = ports.iter().copied();
    for kind in &kinds {
        for level in LEVELS {
            let port = free.next().ok_or("more kinds of sample than entrypoints")?;
            add(&mut config, port, level, kind);
            listeners.push((*kind, level, Target::plain(port)));
        }
    }
    let gateway = Gateway::start(binary, config)?;
    for (_, _, target) in &listeners {
        gateway.wait_listening(target.addr.port())?;
    }
    let mut work = Vec::new();
    for (index, sample) in samples.iter().enumerate() {
        for (_, level, target) in listeners.iter().filter(|(kind, _, _)| **kind == sample.settings) {
            work.push((index, *level, target, &sample.request));
        }
    }
    let answers = spread(&work)?;
    let mut out = vec![BTreeMap::new(); samples.len()];
    for (index, level, verdict) in answers {
        if let Some(verdicts) = out.get_mut(index) {
            verdicts.insert(level.to_string(), verdict);
        }
    }
    Ok(out)
}

fn add(config: &mut Config, port: u16, level: u8, settings: &BTreeMap<&'static str, String>) {
    let id = format!("waf-{port}");
    let mut all = Map::new();
    all.insert("paranoia_level".into(), json!(level.to_string()));
    all.insert("origins".into(), json!(HOST));
    for (key, value) in settings {
        all.insert((*key).into(), json!(value));
    }
    push(&mut config.entrypoints, entrypoint(&id, port));
    push(&mut config.middlewares, json!({"id": id, "name": id, "type": "waf", "config": all}));
    push(
        &mut config.routes,
        json!({"id": id, "name": id, "type": "http", "entrypoints": [id], "rule": "PathPrefix(`/`)", "service_id": "app", "middlewares": [id]}),
    );
}

/// Sends everything over a few lanes, each request from a network of its own:
/// what one client is judged to be must not reach the next.
fn spread(work: &[(usize, u8, &Target, &Request)]) -> Result<Vec<(usize, u8, String)>> {
    let next = AtomicUsize::new(0);
    let lanes: Vec<Result<Vec<_>>> = std::thread::scope(|scope| {
        let lanes: Vec<_> = (0..LANES)
            .map(|_| {
                scope.spawn(|| {
                    let mut out = Vec::new();
                    while let Some((nth, (index, level, target, request))) = take(&next, work) {
                        let client = format!("11.{}.{}.1", nth / 250 + 1, nth % 250 + 1);
                        // Behind what the sample itself claims, as a load
                        // balancer would add it.
                        let claimed = request.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("X-Forwarded-For"));
                        let chain = claimed.map_or_else(|| client.clone(), |(_, v)| format!("{v}, {client}"));
                        let response = (*request).clone().header("X-Forwarded-For", &chain).send(target);
                        let response = response.map_err(|e| format!("request {nth} at level {level}, {request:?}: {e}"))?;
                        out.push((*index, *level, verdict(response.status)));
                    }
                    Ok(out)
                })
            })
            .collect();
        lanes.into_iter().map(|l| l.join().unwrap_or_else(|_| Err("a lane panicked".into()))).collect()
    });
    let mut out = Vec::new();
    for lane in lanes {
        out.extend(lane?);
    }
    Ok(out)
}

fn take<'a, T>(next: &AtomicUsize, work: &'a [T]) -> Option<(usize, &'a T)> {
    let nth = next.fetch_add(1, Ordering::Relaxed);
    work.get(nth).map(|w| (nth, w))
}

fn verdict(status: u16) -> String {
    match status {
        200 => "passed".into(),
        403 => "refused".into(),
        // A preflight is the gateway's own to answer; the backend answers 200.
        204 => "kept from the backend".into(),
        other => format!("answered {other}"),
    }
}

fn attacks() -> Result<Vec<Sample>> {
    ATTACKS.lines().map(|line| sample("", &serde_json::from_str(line)?)).collect()
}

/// The ordinary traffic the Go tests replay in-process.
fn benign() -> Result<Vec<Sample>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../internal/middleware/security/waf/testdata/benign");
    let mut files: Vec<_> = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?.collect::<std::io::Result<_>>()?;
    files.sort_by_key(fs::DirEntry::file_name);
    let mut out = Vec::new();
    for file in files {
        let path = file.path();
        let category = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        for line in fs::read_to_string(&path)?.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            out.push(sample(&format!("{category}/"), &serde_json::from_str(line)?)?);
        }
    }
    Ok(out)
}

fn sample(prefix: &str, value: &Value) -> Result<Sample> {
    let text = |key: &str| value.get(key).and_then(Value::as_str);
    let name = format!("{prefix}{}", text("name").ok_or("a sample has no name")?);
    let mut request = Request::new(text("method").unwrap_or("GET"), text("path").unwrap_or("/"));
    request = request.header("Host", HOST).header("User-Agent", BROWSER).body(text("body").unwrap_or_default());
    if text("body").is_some() {
        request = request.header("Content-Type", "application/x-www-form-urlencoded");
    }
    for (header, value) in value.get("headers").and_then(Value::as_object).into_iter().flatten() {
        request = request.header(header, value.as_str().unwrap_or_default());
    }
    let mut settings = BTreeMap::new();
    for (field, setting) in
        [("profiles", "app_profiles"), ("scope_paths", "app_profile_scope_paths"), ("scope_fields", "app_profile_scope_fields")]
    {
        if let Some(items) = value.get(field).and_then(Value::as_array) {
            settings.insert(setting, items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","));
        }
    }
    let known = value.get("known_fp").or_else(|| value.get("known_gap")).and_then(Value::as_object);
    Ok(Sample { name, request, settings, known: known.into_iter().flat_map(Map::keys).cloned().collect() })
}
