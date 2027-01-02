// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Traffic through the gateway, and what both ends of it looked like.

use std::io::Read;

use serde_json::{Map, Value, json};

use crate::Result;
use crate::gateway::Config;
use crate::http::{Request, Response, Target};
use crate::origin::{Origin, Seen, header};

/// Headers whose values are new each time. That they are there is recorded.
const VARIES: &[&str] = &["Date", "X-Request-Id", "Traceparent", "X-Response-Time", "X-Trace-Id"];

/// The most of a body that goes into a record.
const EXCERPT: usize = 600;

/// Text that differs from run to run, and what stands in its place.
#[derive(Clone, Debug, Default)]
pub struct Names(Vec<(String, &'static str)>);

impl Names {
    /// Writes `name` wherever a record would hold this port.
    #[must_use]
    pub fn port(mut self, port: u16, name: &'static str) -> Self {
        self.0.push((format!(":{port}"), name));
        self
    }

    /// The text with every known port named.
    pub fn apply(&self, text: &str) -> String {
        let named = self.0.iter().fold(text.to_owned(), |text, (from, to)| text.replace(from, to));
        // A content security policy's nonce is new in every answer.
        match named.split_once("'nonce-").and_then(|(before, rest)| Some((before, rest.split_once('\'')?.1))) {
            Some((before, after)) => format!("{before}'nonce-<varies>'{after}"),
            None => named,
        }
    }

    fn headers(&self, headers: &[(String, String)]) -> Value {
        // A compressed text is longer or shorter by what is in it, and ports
        // are in it.
        let is_compressed = headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("Content-Encoding"));
        let mut listed: Vec<String> = headers
            .iter()
            .map(|(name, value)| {
                // The time left of a minute depends on how fast the test is.
                let counting = name.eq_ignore_ascii_case("Retry-After") && value.parse().is_ok_and(|s: u32| s > 1);
                let length = is_compressed && name.eq_ignore_ascii_case("Content-Length");
                let varies =
                    counting || length || VARIES.iter().any(|v| v.eq_ignore_ascii_case(name)) && !value.starts_with("client-");
                format!("{}: {}", usual(name), if varies { "<varies>".to_owned() } else { self.apply(value) })
            })
            .collect();
        // Their order on the wire is the map's in one language and the
        // program's in the other, and means nothing.
        listed.sort();
        json!(listed)
    }

    /// What a client received.
    pub fn answer(&self, response: &Response) -> Value {
        let mut out = Map::new();
        out.insert("status".into(), json!(response.status));
        out.insert("headers".into(), self.headers(&response.headers));
        // An echoed request is recorded once, as the backend's view of it.
        let echoed = response.json().is_ok_and(|v| v.get("origin").is_some());
        if !echoed && !response.body.is_empty() {
            let text = match response.header("Content-Encoding") {
                Some("gzip") => "<gzip>".to_owned(),
                Some(_) => "<encoded>".to_owned(),
                None => match response.header("X-Request-Id") {
                    Some(id) => self.apply(&response.text()).replace(id, "<varies>"),
                    None => self.apply(&response.text()),
                },
            };
            out.insert("body".into(), json!(text.chars().take(EXCERPT).collect::<String>()));
        }
        Value::Object(out)
    }

    /// What a backend received.
    pub fn arrival(&self, seen: &Seen) -> Value {
        let mut out = Map::new();
        out.insert("line".into(), json!(self.apply(&seen.line)));
        out.insert("headers".into(), self.headers(&seen.headers));
        if !seen.body.is_empty() {
            out.insert("body".into(), json!(String::from_utf8_lossy(&seen.body).chars().take(EXCERPT).collect::<String>()));
        }
        Value::Object(out)
    }

    /// Sends a request and records both ends.
    pub fn exchange(&self, request: &Request, target: &Target, origin: &Origin) -> Result<(Response, Value)> {
        origin.drain();
        let response = request.send(target)?;
        let mut out = self.answer(&response);
        if let Some(fields) = out.as_object_mut() {
            // An earlier request that was cut short may only arrive now.
            let client = request.headers.iter().find(|(n, _)| n == "X-Forwarded-For").map(|(_, v)| v.as_str());
            let ours = |seen: &&Seen| client.is_none_or(|c| header(seen, "X-Forwarded-For").is_none_or(|v| v.contains(c)));
            let arrived: Vec<Value> = origin.drain().iter().filter(ours).map(|s| self.arrival(s)).collect();
            fields.insert("backend".into(), json!(arrived));
        }
        Ok((response, out))
    }
}

/// A header's name as it is usually written: its case means nothing, and
/// each gateway has its own habit.
fn usual(name: &str) -> String {
    let word = |word: &str| {
        let mut letters = word.chars();
        letters
            .next()
            .map(|first| first.to_ascii_uppercase())
            .into_iter()
            .chain(letters.map(|c| c.to_ascii_lowercase()))
            .collect()
    };
    name.split('-').map(word).collect::<Vec<String>>().join("-")
}

/// An address of its own for a case, always the same one, so that what the
/// gateway concludes about one client never reaches the next case.
pub fn client(name: &str) -> String {
    let hash = name.bytes().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193));
    let [a, b, c, _] = hash.to_be_bytes();
    // Octets of 1 to 250: .0 and .255 are not a host's.
    format!("11.{}.{}.{}", a % 250 + 1, b % 250 + 1, c % 250 + 1)
}

/// An HTTP entrypoint on loopback.
pub fn entrypoint(id: &str, port: u16) -> Value {
    json!({"id": id, "name": id, "address": format!("127.0.0.1:{port}"), "type": 0, "protocol": 0})
}

/// A service with one or more HTTP backends.
pub fn service(id: &str, ports: &[u16]) -> Value {
    let targets: Vec<Value> = ports.iter().map(|p| json!({"url": format!("http://127.0.0.1:{p}"), "weight": 1})).collect();
    json!({"id": id, "name": id, "backend_type": "http", "load_balancer_policy": "round_robin", "weighted_targets": targets})
}

/// A route on the `web` entrypoint.
pub fn route(id: &str, rule: &str, service: &str, middlewares: &[&str]) -> Value {
    json!({"id": id, "name": id, "type": "http", "entrypoints": ["web"], "rule": rule, "service_id": service, "middlewares": middlewares})
}

/// Adds an element to one of a configuration's lists.
pub fn push(list: &mut Value, item: Value) {
    if let Some(items) = list.as_array_mut() {
        items.push(item);
    }
}

/// A gateway with one plaintext entrypoint, `web`, and one backend, `app`.
pub fn one_backend(web: u16, origin: &Origin) -> Config {
    Config {
        entrypoints: json!([entrypoint("web", web)]),
        services: json!([service("app", &[origin.port])]),
        ..Config::default()
    }
}

/// Everything a peer sends until it closes or falls silent.
pub fn read_all(stream: &mut dyn Read) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n @ 1..) = stream.read(&mut chunk) {
        out.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    out
}
