// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Settings saved through the API, and whether traffic obeys them.

use std::collections::BTreeSet;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::Run;
use crate::Result;
use crate::gateway::{Config, Gateway, free_ports};
use crate::golden::outline;
use crate::http::{Request, Response, Target};
use crate::origin::{Origin, header};
use crate::session::{Session, Sessions, call, establish, expect_ok};
use crate::traffic::{client, entrypoint, route, service};

/// A change is in force at once; this is the slack a busy machine gets.
const SETTLE: Duration = Duration::from_secs(5);
const SECRET: &str = "wr1te-0nly-Secret";

/// Runs it.
pub fn run(run: &mut Run<'_>) -> Result<()> {
    let origin = Origin::start("app")?;
    let [web, later] = free_ports()?;
    let config = Config { entrypoints: json!([entrypoint("web", web)]), ..Config::default() };
    let mut gateway = Gateway::start(run.binary, config)?;
    gateway.wait_listening(web)?;
    let sessions = establish(&gateway)?;
    let admin = &sessions.admin;
    saving(run, &gateway, admin, &origin, web)?;
    refusals(run, &gateway, admin)?;
    secrets(run, &gateway, &sessions, web)?;
    transfer(run, &gateway, admin, web)?;
    listeners(run, &mut gateway, admin, web, later)?;

    let before = everything(&gateway, admin)?;
    gateway.restart()?;
    gateway.wait_listening(web)?;
    run.claim(TcpStream::connect(("127.0.0.1", later)).is_err(), || "a deleted entrypoint listens after a restart".into());
    let after = everything(&gateway, admin)?;
    run.claim(before == after, || format!("a restart changed the configuration:\n      {before}\n      {after}"));
    let status = visit(web, "/a")?.status;
    run.claim(status == 200, || format!("after a restart a saved route answers {status}"));
    Ok(())
}

fn put(path: &str, body: &Value) -> Request {
    Request::new("PUT", path).json(body)
}

fn rpc(name: &str, body: &Value) -> Request {
    Request::new("POST", &format!("/gateon.v1.ApiService/{name}")).json(body)
}

/// An answer's text without the request's own number.
fn text(response: &Response) -> String {
    response.header("X-Request-Id").map_or_else(|| response.text(), |id| response.text().replace(id, "<varies>"))
}

fn visit(port: u16, path: &str) -> Result<Response> {
    Request::new("GET", path).header("X-Forwarded-For", &client(path)).send(&Target::plain(port))
}

/// Asks until the answer is the wanted one, or gives the last.
fn settles(port: u16, path: &str, want: u16) -> Result<u16> {
    let start = Instant::now();
    loop {
        let status = visit(port, path)?.status;
        if status == want || start.elapsed() > SETTLE {
            return Ok(status);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn saving(run: &mut Run<'_>, gateway: &Gateway, admin: &Session, origin: &Origin, web: u16) -> Result<()> {
    expect_ok(gateway, Some(admin), put("/v1/services", &service("app", &[origin.port])))?;
    let tag = |value: &str| json!({"id": "tag", "name": "tag", "type": "headers", "config": {"set_request_X-Tag": value}});
    expect_ok(gateway, Some(admin), put("/v1/middlewares", &tag("one")))?;
    let saved = expect_ok(gateway, Some(admin), put("/v1/routes", &route("a", "PathPrefix(`/a`)", "app", &["tag"])))?;
    run.records.add("save: a route", outline(&saved))?;
    let status = settles(web, "/a", 200)?;
    run.claim(status == 200, || format!("a saved route answers {status}"));

    expect_ok(gateway, Some(admin), put("/v1/middlewares", &tag("two")))?;
    let start = Instant::now();
    let mut seen = None;
    while seen.as_deref() != Some("two") && start.elapsed() < SETTLE {
        origin.drain();
        visit(web, "/a")?;
        seen = origin.drain().first().and_then(|s| header(s, "X-Tag")).map(str::to_owned);
    }
    run.claim(seen.as_deref() == Some("two"), || format!("a changed middleware still says {seen:?}"));

    let mut entry = route("paused", "PathPrefix(`/paused`)", "app", &[]);
    for (disabled, want) in [(false, 200), (true, 404), (false, 200)] {
        if let Some(fields) = entry.as_object_mut() {
            fields.insert("disabled".into(), json!(disabled));
        }
        expect_ok(gateway, Some(admin), put("/v1/routes", &entry))?;
        let status = settles(web, "/paused", want)?;
        run.claim(status == want, || format!("a route saved with disabled={disabled} answers {status}"));
    }
    let removed = expect_ok(gateway, Some(admin), Request::new("DELETE", "/v1/routes/paused"))?;
    run.records.add("delete: a route", outline(&removed))?;
    let status = settles(web, "/paused", 404)?;
    run.claim(status == 404, || format!("a deleted route answers {status}"));
    Ok(())
}

fn refusals(run: &mut Run<'_>, gateway: &Gateway, admin: &Session) -> Result<()> {
    let middleware = |kind: &str, config: Value| json!({"id": "bad", "name": "bad", "type": kind, "config": config});
    for (name, path, body, refused) in [
        ("a rule that does not parse", "/v1/routes", route("bad", "PathPrefix(`/x`", "app", &[]), true),
        ("a rule with an unknown condition", "/v1/routes", route("bad", "PathPrefixx(`/x`)", "app", &[]), true),
        ("a route to no such service", "/v1/routes", route("bad", "PathPrefix(`/x`)", "nope", &[]), false),
        ("a route with no such middleware", "/v1/routes", route("bad", "PathPrefix(`/x`)", "app", &["nope"]), false),
        ("a route with no name", "/v1/routes", json!({}), false),
        (
            "a service whose address is not one",
            "/v1/services",
            json!({"id": "bad", "name": "bad", "weighted_targets": [{"url": "::not a url"}]}),
            false,
        ),
        (
            "a service at a file",
            "/v1/services",
            json!({"id": "bad", "name": "bad", "weighted_targets": [{"url": "file:///etc/passwd"}]}),
            false,
        ),
        ("a middleware of no kind", "/v1/middlewares", middleware("nope", json!({})), true),
        (
            "a limit that is not a number",
            "/v1/middlewares",
            middleware("ratelimit", json!({"requests_per_minute": "many"})),
            true,
        ),
        ("an expression that does not compile", "/v1/middlewares", middleware("rewrite", json!({"pattern": "("})), true),
        (
            "credentials for every origin",
            "/v1/middlewares",
            middleware("cors", json!({"allowed_origins": "*", "allow_credentials": "true"})),
            true,
        ),
        ("an entrypoint at no address", "/v1/entrypoints", json!({"id": "bad", "name": "bad", "address": "nowhere"}), false),
        ("a field nobody knows", "/v1/routes", json!({"id": "bad", "colour": "red"}), false),
        ("a number where a name belongs", "/v1/routes", json!({"id": 7}), false),
    ] {
        // The entrypoint route answers to this spelling for writes.
        let path = if path == "/v1/entrypoints" { "/v1/entryPoints" } else { path };
        let response = call(gateway, Some(admin), put(path, &body))?;
        run.claim(!refused || response.status == 400, || format!("{name} was answered {}: {}", response.status, response.text()));
        let text = if response.status >= 400 { text(&response) } else { String::new() };
        run.records.add(format!("refuse: {name}"), json!({"answer": outline(&response), "text": text}))?;
        if response.status < 300 {
            call(gateway, Some(admin), Request::new("DELETE", &format!("{path}/bad")))?;
        }
    }
    not_json(run, gateway, admin)
}

fn not_json(run: &mut Run<'_>, gateway: &Gateway, admin: &Session) -> Result<()> {
    let request = Request::new("PUT", "/v1/routes").header("Content-Type", "application/json").body("{");
    let response = call(gateway, Some(admin), request)?;
    run.records.add("refuse: a body that is not JSON", json!({"answer": outline(&response), "text": text(&response)}))
}

fn secrets(run: &mut Run<'_>, gateway: &Gateway, sessions: &Sessions, web: u16) -> Result<()> {
    let admin = Some(&sessions.admin);
    let lock =
        json!({"id": "lock", "name": "lock", "type": "auth", "config": {"type": "basic", "username": "ann", "password": SECRET}});
    let saved = expect_ok(gateway, admin, put("/v1/middlewares", &lock))?;
    run.claim(!saved.text().contains(SECRET), || "saving a middleware echoes its password".into());
    expect_ok(gateway, admin, put("/v1/routes", &route("locked", "PathPrefix(`/locked`)", "app", &["lock"])))?;
    for (role, session) in sessions.callers() {
        for path in ["/v1/middlewares", "/v1/global", "/v1/config/export"] {
            let text = call(gateway, session, Request::new("GET", path))?.text();
            let leaks = text.contains(SECRET) || text.contains("0123456789abcdef0123456789abcdef");
            run.claim(!leaks, || format!("{path} shows {role} a stored secret"));
        }
        for call_name in ["ListMiddlewares", "GetGlobalConfig"] {
            let text = call(gateway, session, rpc(call_name, &json!({})))?.text();
            run.claim(!text.contains(SECRET), || format!("{call_name} shows {role} a stored secret"));
        }
    }
    // What the dashboard does: load, change something else, save it back.
    let listed = expect_ok(gateway, admin, Request::new("GET", "/v1/middlewares"))?.json()?;
    let items = listed.as_array().or_else(|| listed.get("middlewares").and_then(Value::as_array)).cloned().unwrap_or_default();
    let mut shown = items.into_iter().find(|m| m.get("id") == Some(&json!("lock"))).ok_or("the middleware is not listed")?;
    if let Some(fields) = shown.as_object_mut() {
        fields.insert("name".into(), json!("renamed"));
    }
    expect_ok(gateway, admin, put("/v1/middlewares", &shown))?;
    let credentials = crate::encoding::base64(format!("ann:{SECRET}").as_bytes());
    let request = Request::new("GET", "/locked")
        .header("X-Forwarded-For", &client("locked"))
        .header("Authorization", &format!("Basic {credentials}"));
    let status = request.send(&Target::plain(web))?.status;
    run.claim(status == 200, || format!("saving back what was shown lost the password: {status}"));
    let status = visit(web, "/locked")?.status;
    run.claim(status == 401, || format!("the lock lets a stranger in: {status}"));
    Ok(())
}

fn transfer(run: &mut Run<'_>, gateway: &Gateway, admin: &Session, web: u16) -> Result<()> {
    let exported = expect_ok(gateway, Some(admin), Request::new("GET", "/v1/config/export"))?;
    let body = exported.json()?;
    // In an order of its own: that of the parts means nothing in JSON.
    let parts: BTreeSet<_> = body.as_object().into_iter().flat_map(|parts| parts.keys()).collect();
    run.records.add("export: its form", json!(parts))?;
    let checked = call(gateway, Some(admin), Request::new("POST", "/v1/config/validate").json(&body))?;
    run.claim(checked.status == 200, || format!("the gateway's own export does not validate: {}", checked.text()));
    expect_ok(gateway, Some(admin), Request::new("DELETE", "/v1/routes/a"))?;
    let status = settles(web, "/a", 404)?;
    run.claim(status == 404, || format!("a deleted route answers {status}"));
    let imported = expect_ok(gateway, Some(admin), Request::new("POST", "/v1/config/import").json(&body))?;
    run.records.add("import: its own export", json!({"answer": outline(&imported), "text": text(&imported)}))?;
    let status = settles(web, "/a", 200)?;
    run.claim(status == 200, || format!("an imported route answers {status}"));
    Ok(())
}

/// A listener opens and closes at a restart, as the dashboard says it does.
fn listeners(run: &mut Run<'_>, gateway: &mut Gateway, admin: &Session, web: u16, later: u16) -> Result<()> {
    let listens = |port: u16| TcpStream::connect(("127.0.0.1", port)).is_ok();
    expect_ok(gateway, Some(admin), put("/v1/entryPoints", &entrypoint("later", later)))?;
    run.records.add("entrypoint: a new one listens before a restart", json!(listens(later)))?;
    gateway.restart()?;
    gateway.wait_listening(web)?;
    run.claim(gateway.wait_listening(later).is_ok(), || "a new entrypoint does not listen after a restart".into());
    expect_ok(gateway, Some(admin), Request::new("DELETE", "/v1/entryPoints/later"))?;
    run.records.add("entrypoint: a deleted one listens before a restart", json!(listens(later)))
}

/// The whole configuration, as the API tells it.
fn everything(gateway: &Gateway, admin: &Session) -> Result<Value> {
    let mut out = Vec::new();
    for path in ["/v1/routes", "/v1/services", "/v1/middlewares", "/v1/entrypoints", "/v1/tls-options", "/v1/global"] {
        out.push(expect_ok(gateway, Some(admin), Request::new("GET", path))?.json()?);
    }
    Ok(json!(out))
}
