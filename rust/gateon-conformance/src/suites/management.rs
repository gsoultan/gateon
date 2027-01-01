// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who may call what, and the form of every answer.
//!
//! Every management route and every ApiService call is made as a stranger, a
//! viewer, an operator and an administrator, and what each was told is
//! recorded.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use super::Run;
use crate::Result;
use crate::gateway::{Config, Gateway};
use crate::golden::outline;
use crate::http::{Request, Response, connect_within, read_response};
use crate::session::{Session, Sessions, call, establish};

const REST: &str = include_str!("../../surface/rest.txt");
const RPC: &str = include_str!("../../surface/rpc.txt");
const PROTO: &str = include_str!("../../../../proto/gateon/v1/api.proto");

/// Runs the suite.
pub fn run(run: &mut Run<'_>) -> Result<()> {
    let gateway = Gateway::start(run.binary, config())?;
    let sessions = establish(&gateway)?;
    headers(run, &gateway)?;
    let mut client = 0;
    covers_every_route(run)?;
    rest(run, &gateway, &sessions, &mut client)?;
    calls(run, &gateway, &sessions, &mut client)?;
    Ok(())
}

fn config() -> Config {
    Config {
        routes: json!([{"id": "echo", "name": "Echo", "type": "http", "rule": "PathPrefix(`/echo`)", "service_id": "echo", "middlewares": ["tag"]}]),
        services: json!([{"id": "echo", "name": "Echo", "backend_type": "http", "load_balancer_policy": "round_robin", "weighted_targets": [{"url": "http://127.0.0.1:9"}]}]),
        middlewares: json!([{"id": "tag", "name": "Tag", "type": "headers", "config": {"set_response_X-Tag": "1"}}]),
        ..Config::default()
    }
}

/// What the browser is told to enforce on everything the dashboard shows.
fn headers(run: &mut Run<'_>, gateway: &Gateway) -> Result<()> {
    let response = Request::new("GET", "/readyz").send(&gateway.management)?;
    for (name, want) in [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "SAMEORIGIN"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Permissions-Policy", "geolocation=(), microphone=(), camera=()"),
    ] {
        run.claim(response.header(name) == Some(want), || format!("{name} is {:?}, not {want:?}", response.header(name)));
    }
    let policy = response.header("Content-Security-Policy").unwrap_or_default();
    for directive in
        ["default-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'self'", "form-action 'self'"]
    {
        run.claim(policy.contains(directive), || format!("the content security policy lacks {directive}: {policy}"));
    }
    run.claim(response.header("Server").is_none(), || "the management listener names its software".into());
    Ok(())
}

/// What a surface file says about a route or a call.
#[derive(Clone, Copy, PartialEq)]
enum Flag {
    Plain,
    Stream,
    Public,
    Outward,
    Host,
    Apart,
    Grows,
}

impl Flag {
    fn parse(word: Option<&str>) -> Result<Self> {
        Ok(match word {
            None => Self::Plain,
            Some("stream") => Self::Stream,
            Some("public") => Self::Public,
            Some("outward") => Self::Outward,
            Some("host") => Self::Host,
            Some("apart") => Self::Apart,
            Some("grows") => Self::Grows,
            Some(other) => return Err(format!("no surface flag is named {other}").into()),
        })
    }

    /// Whether the suite makes the call as this role.
    fn calls(self, role: &str) -> bool {
        match self {
            Self::Plain | Self::Stream | Self::Public | Self::Grows => true,
            Self::Outward | Self::Apart => role == "anonymous",
            Self::Host => role == "anonymous" || role == "viewer",
        }
    }
}

/// Gives each public call a client address of its own, so the budget of one
/// does not decide the answer to another.
fn from_new_client(request: Request, flag: Flag, next: &mut u8) -> Request {
    if flag != Flag::Public {
        return request;
    }
    *next += 1;
    request.header("X-Forwarded-For", &format!("198.51.100.{next}"))
}

/// A route the gateway registers and this suite does not call is one whose
/// permissions nobody has recorded.
fn covers_every_route(run: &mut Run<'_>) -> Result<()> {
    /// Served outside the management API, or only when a setting asks.
    const APART: &[&str] = &["/healthz", "/readyz", "/.well-known/", "/jwks", "/token", "/debug/pprof/"];
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../internal/server");
    let mut found = 0;
    let mut pending = vec![root];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let path = entry?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if path.is_dir() {
                pending.push(path);
            } else if name.ends_with(".go") && !name.ends_with("_test.go") {
                for route in registered(&fs::read_to_string(&path)?) {
                    found += 1;
                    let listed =
                        REST.lines().any(|l| l == route || l.strip_prefix(&route).is_some_and(|rest| rest.starts_with(' ')));
                    run.claim(listed || APART.iter().any(|a| route.contains(a)), || {
                        format!("{route} is registered in {name} and missing from surface/rest.txt")
                    });
                }
            }
        }
    }
    run.claim(found > 100, || {
        format!("only {found} routes were found in internal/server; the way they are registered has changed")
    });
    Ok(())
}

/// The patterns a Go file passes to `HandleFunc` and `Handle`.
fn registered(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for call in ["HandleFunc(\"", "Handle(\""] {
        out.extend(
            source.split(call).skip(1).filter_map(|rest| rest.split('"').next()).filter(|p| p.contains('/')).map(str::to_owned),
        );
    }
    out
}

fn rest(run: &mut Run<'_>, gateway: &Gateway, sessions: &Sessions, client: &mut u8) -> Result<()> {
    for line in REST.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let mut words = line.split(' ');
        let (Some(method), Some(path)) = (words.next(), words.next()) else {
            return Err(format!("surface/rest.txt: {line:?}").into());
        };
        let flag = Flag::parse(words.next())?;
        for (role, session) in sessions.callers().into_iter().filter(|(role, _)| flag.calls(role)) {
            let mut request = from_new_client(Request::new(method, &concrete(path)), flag, client);
            if method != "GET" {
                request = request.json(&json!({}));
            }
            let mut answer = answer(gateway, session, request, flag == Flag::Stream)?;
            leave_out_host(&mut answer);
            if flag == Flag::Grows {
                leave_out_counts(&mut answer);
            }
            run.records.add(format!("{method} {path} as {role}"), answer)?;
        }
    }
    Ok(())
}

fn calls(run: &mut Run<'_>, gateway: &Gateway, sessions: &Sessions, client: &mut u8) -> Result<()> {
    let names: Vec<&str> =
        PROTO.lines().filter_map(|l| l.trim().strip_prefix("rpc ")).filter_map(|l| l.split('(').next()).map(str::trim).collect();
    let mut flags = BTreeMap::new();
    for line in RPC.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let (name, flag) = line.split_once(' ').ok_or_else(|| format!("surface/rpc.txt: {line:?}"))?;
        if !names.contains(&name) {
            return Err(format!("surface/rpc.txt names {name}, which api.proto does not have").into());
        }
        flags.insert(name, Flag::parse(Some(flag))?);
    }
    for name in names {
        let flag = flags.get(name).copied().unwrap_or(Flag::Plain);
        for (role, session) in sessions.callers().into_iter().filter(|(role, _)| flag.calls(role)) {
            let request = Request::new("POST", &format!("/gateon.v1.ApiService/{name}")).json(&json!({}));
            let response = call(gateway, session, from_new_client(request, flag, client))?;
            let mut answer = with_code(&response);
            leave_out_host(&mut answer);
            leave_out_reasons(&mut answer);
            if flag == Flag::Grows {
                leave_out_counts(&mut answer);
            }
            run.records.add(format!("rpc {name} as {role}"), answer)?;
        }
    }
    Ok(())
}

/// Readings of the host the suite runs on. They are left out when zero or
/// false, so a loaded machine, or one with no way out, answers other fields.
fn leave_out_host(value: &mut Value) {
    const HOST: &[&str] = &["governor", "ebpf", "publicIp", "public_ip", "cloudflareReachable", "cloudflare_reachable"];
    if let Value::Object(fields) = value {
        fields.retain(|name, _| !HOST.contains(&name.as_str()));
        fields.values_mut().for_each(leave_out_host);
    }
}

/// Connect leaves an empty reason out, and whether there is one depends on
/// whether the Internet was reached, or tried yet.
fn leave_out_reasons(value: &mut Value) {
    let depends = value.pointer_mut("/body/dependencies").and_then(Value::as_array_mut);
    depends.into_iter().flatten().filter_map(Value::as_object_mut).for_each(|one| drop(one.remove("error")));
}

/// What a busy gateway writes in the background is there or not yet, so its
/// lists and counts are left out. Connect leaves out empty ones itself.
fn leave_out_counts(value: &mut Value) {
    if let Value::Object(fields) = value {
        fields.retain(|_, v| !matches!(v, Value::Array(_)) && v != "number");
        fields.values_mut().for_each(leave_out_counts);
    }
}

/// A Connect refusal's code is what clients branch on, so it is kept whole.
fn with_code(response: &Response) -> Value {
    let mut out = outline(response);
    if let (Some(fields), Some(code)) =
        (out.as_object_mut(), response.json().ok().filter(|_| response.status != 200).and_then(|b| b.get("code").cloned()))
    {
        fields.insert("code".into(), code);
    }
    out
}

/// What a route said. An event stream is recorded as open or refused: some
/// send nothing, not even a head, until there is an event.
fn answer(gateway: &Gateway, session: Option<&Session>, request: Request, stream: bool) -> Result<Value> {
    let what = format!("{} {}", request.method, request.target);
    if !stream {
        return Ok(outline(&call(gateway, session, request)?));
    }
    let request = match session {
        Some(s) => request.header("Cookie", &s.cookie),
        None => request,
    };
    let mut connection = connect_within(&gateway.management, Duration::from_millis(700))?;
    connection.write_all(&request.bytes(&gateway.management.addr.to_string()))?;
    match read_response(&mut connection, true) {
        Ok(r) if r.status == 200 && r.header("Content-Type") == Some("text/event-stream") => Ok(json!("open")),
        Ok(r) => Ok(json!({"status": r.status})),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)) =>
        {
            Ok(json!("open"))
        }
        Err(e) => Err(format!("{what}: {e}").into()),
    }
}

/// A route with its `{placeholders}` naming something that does not exist.
fn concrete(path: &str) -> String {
    path.split('/').map(|part| if part.starts_with('{') { "missing" } else { part }).collect::<Vec<_>>().join("/")
}
