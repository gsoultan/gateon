// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Every middleware, each on a route of its own, as `surface/middlewares.json`
//! sets it up.

use std::time::Duration;

use serde_json::{Map, Value, json};

use super::Run;
use crate::Result;
use crate::encoding::base64url;
use crate::gateway::{Gateway, free_ports};
use crate::http::{Request, Target};
use crate::origin::Origin;
use crate::traffic::{Names, client, one_backend, push, route};

const SURFACE: &str = include_str!("../../surface/middlewares.json");
const JWT_SECRET: &str = "0123456789abcdef0123456789abcdef";

/// Runs it.
pub fn run(run: &mut Run<'_>) -> Result<()> {
    let origin = Origin::start("app")?;
    let auth = Origin::start("auth")?;
    let [web, closed] = free_ports()?;
    let surface = SURFACE.replace("{auth}", &auth.port.to_string()).replace("{closed}", &closed.to_string());
    let surface: Map<String, Value> = serde_json::from_str(&surface)?;
    let mut config = one_backend(web, &origin);
    for (id, entry) in &surface {
        let mut used = Vec::new();
        if let Some(kind) = entry.get("type") {
            push(&mut config.middlewares, json!({"id": id, "name": id, "type": kind, "config": entry.get("config")}));
            used.push(id.as_str());
        }
        push(&mut config.routes, route(id, &format!("PathPrefix(`/{id}`)"), "app", &used));
    }
    covers_every_kind(run, &surface);
    let gateway = Gateway::start(run.binary, config)?;
    gateway.wait_listening(web)?;
    let names =
        Names::default().port(origin.port, ":<app>").port(auth.port, ":<auth>").port(closed, ":<closed>").port(web, ":<web>");
    let target = Target::plain(web);
    for (id, entry) in &surface {
        for case in entry.get("requests").and_then(Value::as_array).into_iter().flatten() {
            let name = format!("{id}: {}", case.get("name").and_then(Value::as_str).ok_or("a case has no name")?);
            let request = request(id, &name, case);
            let times = case.get("times").and_then(Value::as_u64).unwrap_or(1);
            let mut answers = Vec::new();
            for _ in 0..times {
                let mut answer = names.exchange(&request, &target, &origin).map_err(|e| format!("{name}: {e}"))?.1;
                // A header that is there in one answer and not in the next.
                if let (Some(header), Some(Value::Array(headers))) =
                    (case.get("unsteady").and_then(Value::as_str), answer.get_mut("headers"))
                {
                    headers.retain(|h| !h.as_str().is_some_and(|h| h.starts_with(header)));
                }
                answers.push(answer);
                // What a request teaches the gateway may be noted just after
                // it is answered.
                if times > 1 {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            let record = if answers.len() == 1 { answers.pop().unwrap_or_default() } else { Value::Array(answers) };
            run.records.add(name, record)?;
        }
    }
    Ok(())
}

/// A middleware nobody exercises is one the next implementation can omit.
fn covers_every_kind(run: &mut Run<'_>, surface: &Map<String, Value>) {
    /// Needs a service outside this process: an identity provider, Cloudflare,
    /// a country database, a browser, or a module. Each has its own suite or
    /// its own tests.
    const APART: &[&str] = &["oidc", "turnstile", "geoip", "wasm", "bot_management", "tls_binding", "waf"];
    let source = include_str!("../../../../internal/middleware/factory.go");
    let create = source.split("switch m.Type {").nth(1).and_then(|s| s.split("\n\tdefault:").next()).unwrap_or_default();
    let kinds = create.lines().filter_map(|l| l.strip_prefix("\tcase \"")?.strip_suffix("\":"));
    let mut found = 0;
    for kind in kinds {
        found += 1;
        let used = surface.values().any(|e| e.get("type").and_then(Value::as_str) == Some(kind));
        run.claim(used || APART.contains(&kind), || {
            format!("middleware {kind} is in the factory and not in surface/middlewares.json")
        });
    }
    run.claim(found > 30, || format!("only {found} middleware kinds were found in factory.go; its shape has changed"));
}

fn request(id: &str, name: &str, case: &Value) -> Request {
    let text = |key: &str| case.get(key).and_then(Value::as_str);
    let mut request = Request::new(text("method").unwrap_or("GET"), &format!("/{id}{}", text("path").unwrap_or_default()));
    request = request.header("X-Forwarded-For", &text("client").map_or_else(|| client(name), str::to_owned));
    for (header, value) in case.get("headers").and_then(Value::as_object).into_iter().flatten() {
        request = request.header(header, value.as_str().unwrap_or_default());
    }
    if let Some(claims) = case.get("jwt") {
        request = request.header("Authorization", &format!("Bearer {}", jwt(claims)));
    }
    let body = text("body").unwrap_or_default();
    if let Some(key) = text("hmac") {
        request = request.header("X-Sig", &format!("sha256={}", hex(&sign(key, body.as_bytes()))));
    }
    if case.get("chunked").is_some() {
        request = request.header("Transfer-Encoding", "chunked");
        return request.body(format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len()));
    }
    request.body(body)
}

fn sign(key: &str, message: &[u8]) -> Vec<u8> {
    ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.as_bytes()), message).as_ref().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A token with its claims in the order of their names, as it was recorded.
fn jwt(claims: &Value) -> String {
    let claims: std::collections::BTreeMap<_, _> = claims.as_object().into_iter().flatten().collect();
    let claims = serde_json::to_string(&claims).unwrap_or_default();
    let signed = format!("{}.{}", base64url(br#"{"alg":"HS256","typ":"JWT"}"#), base64url(claims.as_bytes()));
    let signature = base64url(&sign(JWT_SECRET, signed.as_bytes()));
    format!("{signed}.{signature}")
}
