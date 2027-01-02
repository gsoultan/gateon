// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Choosing a route and a backend, and carrying what is not plain HTTP.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::Run;
use crate::Result;
use crate::gateway::{Certificate, Config, Gateway, Workdir, free_ports};
use crate::http::{Request, Target, connect};
use crate::origin::{Origin, header, start_tcp_echo, start_udp_echo, websocket_accept};
use crate::traffic::{Names, client, entrypoint, one_backend, push, read_all, route, service};

/// Runs it.
pub fn run(run: &mut Run<'_>) -> Result<()> {
    routing(run)?;
    balancing(run)?;
    discovered(run)?;
    streams(run)?;
    tls(run)?;
    layer_four(run)
}

const ROUTES: &[(&str, &str, i32)] = &[
    ("prefix", "PathPrefix(`/api`)", 0),
    ("longer-prefix", "PathPrefix(`/api/v2`)", 0),
    ("exact", "Path(`/api/exact`)", 0),
    ("priority", "PathPrefix(`/api/v2/first`)", 50),
    ("outranked", "Path(`/api/v2/first/x`)", 1),
    ("method", "Path(`/method`) && Methods(`POST`, `PUT`)", 0),
    ("header", "Path(`/header`) && Headers(`X-Env`, `prod`)", 0),
    ("regex", "PathRegex(`^/item/[0-9]+$`)", 0),
    ("host", "Host(`shop.example`)", 0),
    ("host-and-path", "Host(`shop.example`) && PathPrefix(`/cart`)", 0),
    ("host-regex", "HostRegexp(`^[a-z]+\\.wild\\.example$`)", 0),
    ("either", "Path(`/one`) || Path(`/two`)", 0),
    ("not", "PathPrefix(`/not`) && !Path(`/not/this`)", 0),
    ("slash", "PathPrefix(`/slash/`)", 0),
    ("admin", "PathPrefix(`/admin`)", 0),
    ("off", "PathPrefix(`/off`)", 0),
    ("broken", "PathPrefix(`/broken`", 0),
    ("nowhere", "PathPrefix(`/nowhere`)", 0),
];

/// Method, path, and one header.
const CHOICES: &[(&str, &str, &str)] = &[
    ("GET", "/api", ""),
    ("GET", "/api/x", ""),
    ("GET", "/apiary", ""),
    ("GET", "/API/x", ""),
    ("GET", "/api/v2/x", ""),
    ("GET", "/api/exact", ""),
    ("GET", "/api/exact/", ""),
    ("GET", "/api/v2/first/x", ""),
    ("GET", "/method", ""),
    ("POST", "/method", ""),
    ("GET", "/header", ""),
    ("GET", "/header", "X-Env: prod"),
    ("GET", "/header", "X-Env: PROD"),
    ("GET", "/item/12", ""),
    ("GET", "/item/x", ""),
    ("GET", "/", "Host: shop.example"),
    ("GET", "/", "Host: SHOP.example:8080"),
    ("GET", "/", "Host: shop.example."),
    ("GET", "/cart/1", "Host: shop.example"),
    ("GET", "/", "Host: a.wild.example"),
    ("GET", "/", "Host: a.b.wild.example"),
    ("GET", "/one", ""),
    ("GET", "/two", ""),
    ("GET", "/not/that", ""),
    ("GET", "/not/this", ""),
    ("GET", "/slash", ""),
    ("GET", "/slash/x", ""),
    ("GET", "/off", ""),
    ("GET", "/broken", ""),
    ("GET", "/nowhere", ""),
    ("GET", "/none", ""),
    ("GET", "/", ""),
    // One resource, spelled so that a router and a backend could disagree.
    ("GET", "//admin", ""),
    ("GET", "/api/../admin", ""),
    ("GET", "/api/%2e%2e/admin", ""),
    ("GET", "/api/..%2fadmin", ""),
    ("GET", "/api/..;/admin", ""),
    ("GET", "/api/..;x=1/admin", ""),
    ("GET", "/api/..\\admin", ""),
    ("GET", "/api/..%5cadmin", ""),
    ("GET", "/%61dmin", ""),
    ("GET", "/admin;x=1", ""),
    ("GET", "/./admin", ""),
    ("GET", "/api/%252e%252e/admin", ""),
    ("GET", "/../../admin", ""),
    ("GET", "/api/%00", ""),
    // The management plane is not served here.
    ("GET", "/v1/global", ""),
    ("GET", "/v1/setup/required", ""),
    ("POST", "/v1/login", ""),
    ("GET", "/healthz", ""),
    ("GET", "/readyz", ""),
    ("GET", "/metrics", ""),
    ("GET", "/debug/pprof/", ""),
    ("POST", "/gateon.v1.ApiService/GetGlobalConfig", ""),
];

fn routing(run: &mut Run<'_>) -> Result<()> {
    let origin = Origin::start("app")?;
    let [web] = free_ports()?;
    let mut config = one_backend(web, &origin);
    for (id, rule, priority) in ROUTES {
        let mark = format!("mark-{id}");
        push(
            &mut config.middlewares,
            json!({"id": mark, "name": mark, "type": "headers", "config": {"set_request_X-Route": id}}),
        );
        let mut entry = route(id, rule, if *id == "nowhere" { "missing" } else { "app" }, &[&mark]);
        if let Some(fields) = entry.as_object_mut() {
            fields.insert("priority".into(), json!(priority));
            fields.insert("disabled".into(), json!(*id == "off"));
        }
        push(&mut config.routes, entry);
    }
    let gateway = Gateway::start(run.binary, config)?;
    gateway.wait_listening(web)?;
    for (method, path, extra) in CHOICES {
        let name = format!("route: {method} {path} {extra}").trim_end().to_owned();
        let mut request = Request::new(method, path).header("X-Forwarded-For", &client(&name));
        if let Some((header, value)) = extra.split_once(": ") {
            request = request.header(header, value);
        }
        origin.drain();
        let response = request.send(&Target::plain(web)).map_err(|e| format!("{name}: {e}"))?;
        let arrived = origin.drain();
        let chosen = arrived.first().and_then(|s| header(s, "X-Route"));
        let record = match (arrived.first(), chosen) {
            (Some(seen), Some(chosen)) => {
                json!({"status": response.status, "route": chosen, "line": seen.line})
            }
            _ => Names::default().port(web, ":<web>").answer(&response),
        };
        let admin = arrived.iter().any(|s| s.line.contains("admin") && header(s, "X-Route") != Some("admin"));
        // What a backend could read as /admin under another route's rules.
        let evasive = admin && !path.contains("%252e");
        run.claim(!evasive, || format!("{path} reached the backend under a route that is not /admin's: {arrived:?}"));
        run.records.add(name, record)?;
    }
    Ok(())
}

/// The service, balanced by this policy, with this weight on its first backend.
fn with_policy(mut service: Value, policy: &str, first: u32) -> Value {
    for (field, value) in [("/load_balancer_policy", json!(policy)), ("/weighted_targets/0/weight", json!(first))] {
        if let Some(slot) = service.pointer_mut(field) {
            *slot = value;
        }
    }
    service
}

fn balancing(run: &mut Run<'_>) -> Result<()> {
    let (a, b) = (Origin::start("a")?, Origin::start("b")?);
    let [web, closed] = free_ports()?;
    let mut config = Config { entrypoints: json!([entrypoint("web", web)]), ..Config::default() };
    config.services = json!([
        service("even", &[a.port, b.port]),
        with_policy(service("weighted", &[a.port, b.port]), "weighted_round_robin", 3),
        with_policy(service("least", &[a.port, b.port]), "least_conn", 1),
        service("dead", &[closed]),
        service("empty", &[]),
    ]);
    for id in ["even", "weighted", "least", "dead", "empty"] {
        push(&mut config.routes, route(id, &format!("PathPrefix(`/{id}`)"), id, &[]));
    }
    let gateway = Gateway::start(run.binary, config)?;
    gateway.wait_listening(web)?;
    let target = Target::plain(web);
    let share = |path: &str, times: u32| -> Result<BTreeMap<String, u32>> {
        let mut share = BTreeMap::new();
        for _ in 0..times {
            let response = Request::new("GET", path).header("X-Forwarded-For", &client(path)).send(&target)?;
            *share.entry(response.header("X-Origin").unwrap_or("none").to_owned()).or_insert(0) += 1;
        }
        Ok(share)
    };
    let even = share("/even", 20)?;
    run.claim(even == BTreeMap::from([("a".into(), 10), ("b".into(), 10)]), || {
        format!("round robin over two backends split 20 as {even:?}")
    });
    let weighted = share("/weighted", 20)?;
    run.claim(weighted == BTreeMap::from([("a".into(), 15), ("b".into(), 5)]), || {
        format!("weights 3 and 1 split 20 as {weighted:?}")
    });
    let least = share("/least", 20)?;
    run.claim(least.values().sum::<u32>() == 20 && !least.contains_key("none"), || {
        format!("least connections lost a request: {least:?}")
    });
    let names = Names::default().port(closed, ":<closed>").port(web, ":<web>");
    for path in ["/dead", "/empty"] {
        for attempt in ["first", "second"] {
            let response = Request::new("GET", path).header("X-Forwarded-For", &client(path)).send(&target)?;
            let leaks = response.text().contains(&closed.to_string());
            run.claim(!leaks, || format!("{path} told the client the backend's address: {}", response.text()));
            run.records.add(format!("no backend: {path}, {attempt} request"), names.answer(&response))?;
        }
    }
    Ok(())
}

/// How long a backend may take to be found: some look every half a minute.
const FOUND: Duration = Duration::from_secs(45);

fn discovered(run: &mut Run<'_>) -> Result<()> {
    let origin = Origin::start("found")?;
    let [web] = free_ports()?;
    let mut config = Config { entrypoints: json!([entrypoint("web", web)]), ..Config::default() };
    let mut listed = service("app", &[]);
    if let Some(fields) = listed.as_object_mut() {
        fields.insert("discovery_url".into(), json!(format!("eureka:http://127.0.0.1:{}/eureka/apps/APP", origin.port)));
    }
    push(&mut config.services, listed);
    push(&mut config.routes, route("app", "PathPrefix(`/`)", "app", &[]));
    let gateway = Gateway::start(run.binary, config)?;
    gateway.wait_listening(web)?;
    let begun = Instant::now();
    let mut is_found = false;
    while !is_found && begun.elapsed() < FOUND {
        std::thread::sleep(Duration::from_millis(200));
        let response = Request::new("GET", "/x").header("X-Forwarded-For", &client("found")).send(&Target::plain(web))?;
        is_found = response.header("X-Origin") == Some("found");
    }
    run.claim(is_found, || format!("the backend that a registry names got no requests: {}", gateway.log_tail()));
    Ok(())
}

fn streams(run: &mut Run<'_>) -> Result<()> {
    let origin = Origin::start("app")?;
    let [web] = free_ports()?;
    let mut config = one_backend(web, &origin);
    push(&mut config.routes, route("all", "PathPrefix(`/`)", "app", &[]));
    let mut gateway = Gateway::start(run.binary, config)?;
    gateway.wait_listening(web)?;
    let target = Target::plain(web);

    let echoed = websocket(&target)?;
    run.claim(echoed == b"\x81\x05hello", || format!("a WebSocket message came back as {echoed:?}"));

    let start = Instant::now();
    let mut stream = connect(&target)?;
    stream.write_all(&Request::new("GET", "/events").header("Connection", "close").bytes("app.example"))?;
    let mut seen = String::new();
    let mut first = None;
    let mut chunk = [0u8; 1024];
    while let Ok(n @ 1..) = stream.read(&mut chunk) {
        seen.push_str(&String::from_utf8_lossy(chunk.get(..n).unwrap_or_default()));
        if first.is_none() && seen.contains("data: 1") {
            first = Some(start.elapsed());
        }
    }
    run.claim(first.is_some_and(|t| t < Duration::from_millis(700)), || {
        format!("the first event was held back: it took {first:?}")
    });
    run.claim(seen.contains("data: 2"), || format!("the second event was lost: {seen:?}"));

    // A large upload arrives whole.
    let body = "0123456789abcdef".repeat(1 << 16);
    origin.drain();
    let response = Request::new("POST", "/upload").body(body.clone()).send(&target)?;
    let arrived = origin.drain().first().is_some_and(|s| s.body == body.as_bytes());
    run.claim(response.status == 200 && arrived, || {
        format!("a 1 MiB upload was answered {} and arrived whole: {arrived}", response.status)
    });
    let response = Request::new("POST", "/upload").header("Content-Length", "10485761").body(vec![b'x'; 11 << 20]).send(&target);
    let status = response.as_ref().map(|r| r.status).unwrap_or_default();
    run.records.add("limits: an upload of more than 10 MiB", json!(status))?;

    // Asked to stop, it finishes what it has begun.
    let asked = target.clone();
    let slow = std::thread::spawn(move || Request::new("GET", "/slow").send(&asked).map(|r| r.status));
    std::thread::sleep(Duration::from_millis(300));
    let stopped = gateway.stop();
    run.claim(stopped.is_ok(), || format!("it did not stop cleanly: {stopped:?}"));
    let answer = slow.join().map_err(|_| "the slow request panicked")?;
    run.claim(matches!(answer, Ok(200)), || format!("a request in flight when the gateway was stopped got {answer:?}"));
    Ok(())
}

/// Opens a WebSocket, sends "hello", and returns what came back.
fn websocket(target: &Target) -> Result<Vec<u8>> {
    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    let mut stream = connect(target)?;
    let open = Request::new("GET", "/websocket")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", KEY);
    stream.write_all(&open.bytes("app.example"))?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        head.extend_from_slice(&byte);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    if !head.starts_with("HTTP/1.1 101 ") || !head.contains(&websocket_accept(KEY)) {
        return Err(format!("the WebSocket was not opened: {head}").into());
    }
    let mut frame = vec![0x81, 0x85, 1, 2, 3, 4];
    frame.extend(b"hello".iter().zip([1u8, 2, 3, 4].iter().cycle()).map(|(b, m)| b ^ m));
    stream.write_all(&frame)?;
    let mut back = vec![0u8; 7];
    stream.read_exact(&mut back)?;
    Ok(back)
}

fn tls(run: &mut Run<'_>) -> Result<()> {
    let origin = Origin::start("app")?;
    let [web, secure] = free_ports()?;
    let certificate = Certificate::issue()?;
    let files = Workdir::new()?;
    let (cert, key) = (files.path().join("cert.pem"), files.path().join("key.pem"));
    fs::write(&cert, &certificate.chain)?;
    fs::write(&key, &certificate.key)?;
    let mut config = one_backend(web, &origin);
    let settings = json!({"enabled": true, "min_tls_version": "TLS1.2", "certificates": [{"id": "c", "name": "c", "cert_file": cert, "key_file": key}]});
    config.global = json!({"tls": settings});
    let mut entry = entrypoint("secure", secure);
    if let Some(fields) = entry.as_object_mut() {
        fields.insert("tls".into(), settings);
    }
    push(&mut config.entrypoints, entry);
    let mut secured = route("all", "PathPrefix(`/`)", "app", &[]);
    if let Some(fields) = secured.as_object_mut() {
        fields.insert("entrypoints".into(), json!(["web", "secure"]));
        fields.insert("tls".into(), json!({"certificate_ids": ["c"]}));
    }
    push(&mut config.routes, secured);
    let onward = config.clone();
    let gateway = Gateway::start(run.binary, config)?;
    gateway.wait_listening(secure)?;
    gateway.wait_listening(web)?;
    let names = Names::default().port(origin.port, ":<app>").port(web, ":<web>").port(secure, ":<secure>");
    let over_tls = Target { addr: Target::plain(secure).addr, tls: Some(certificate.client.clone()) };
    for (name, request, target) in [
        ("tls: a request", Request::new("GET", "/x"), &over_tls),
        ("tls: another host name", Request::new("GET", "/x").header("Host", "other.example"), &over_tls),
        ("tls: plaintext on the TLS port", Request::new("GET", "/x"), &Target::plain(secure)),
        ("tls: the plaintext port beside it", Request::new("GET", "/x?a=1").header("Host", "localhost"), &Target::plain(web)),
        (
            "tls: a write on the plaintext port",
            Request::new("POST", "/x").header("Host", "localhost").body("x"),
            &Target::plain(web),
        ),
    ] {
        let request = request.header("X-Forwarded-For", &client(name));
        let record = match names.exchange(&request, target, &origin) {
            Ok((_, record)) => record,
            Err(_) => json!("closed without an answer"),
        };
        run.records.add(name, record)?;
    }
    let echoed = websocket(&over_tls)?;
    run.claim(echoed == b"\x81\x05hello", || format!("a WebSocket message over TLS came back as {echoed:?}"));
    drop(gateway);
    sent_on(run, onward, web, secure)
}

fn sent_on(run: &mut Run<'_>, mut config: Config, web: u16, secure: u16) -> Result<()> {
    if let Some(settings) = config.global.pointer_mut("/tls").and_then(Value::as_object_mut) {
        settings.insert("auto_redirect".into(), json!(true));
    }
    let gateway = Gateway::start(run.binary, config)?;
    gateway.wait_listening(web)?;
    for method in ["GET", "POST"] {
        let request = Request::new(method, "/x?a=1").header("Host", "localhost").header("X-Forwarded-For", &client("sent on"));
        let response = request.send(&Target::plain(web))?;
        let (status, to) = (response.status, response.header("Location").unwrap_or_default());
        let is_there = status == 307 && to == format!("https://localhost:{secure}/x?a=1");
        run.claim(is_there, || format!("a {method} without TLS was answered {status} and sent on to {to:?}"));
    }
    Ok(())
}

fn layer_four(run: &mut Run<'_>) -> Result<()> {
    let (tcp_echo, udp_echo) = (start_tcp_echo()?, start_udp_echo()?);
    let [tcp, udp, proxied] = free_ports()?;
    let listener = |id: &str, port: u16, kind: u8, protocol: u8| -> Value {
        json!({"id": id, "name": id, "address": format!("127.0.0.1:{port}"), "type": kind, "protocol": protocol})
    };
    let backend = |id: &str, kind: &str, port: u16, proxy: bool| -> Value {
        json!({"id": id, "name": id, "backend_type": kind, "l4_proxy_protocol": proxy, "weighted_targets": [{"url": format!("127.0.0.1:{port}"), "weight": 1}]})
    };
    let forward = |id: &str, kind: &str| -> Value {
        json!({"id": id, "name": id, "type": kind, "entrypoints": [id], "rule": "L4()", "service_id": id})
    };
    let config = Config {
        entrypoints: json!([listener("tcp", tcp, 2, 0), listener("udp", udp, 3, 1), listener("proxied", proxied, 2, 0)]),
        services: json!([
            backend("tcp", "tcp", tcp_echo, false),
            backend("udp", "udp", udp_echo, false),
            backend("proxied", "tcp", tcp_echo, true)
        ]),
        routes: json!([forward("tcp", "tcp"), forward("udp", "udp"), forward("proxied", "tcp")]),
        ..Config::default()
    };
    let gateway = Gateway::start(run.binary, config)?;
    gateway.wait_listening(tcp)?;
    gateway.wait_listening(proxied)?;

    let (back, _) = tcp_round(tcp, b"\x00\x01 not HTTP \xff")?;
    run.claim(back == b"\x00\x01 not HTTP \xff", || format!("bytes over TCP came back as {back:?}"));
    let (back, port) = tcp_round(proxied, b"\x00\x01payload")?;
    let want = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {port} {proxied}\r\n");
    let text = String::from_utf8_lossy(&back).into_owned();
    run.claim(text.starts_with("PROXY TCP4 127.0.0.1 ") && text.ends_with("\r\n\0\u{1}payload"), || {
        format!("the PROXY header was {text:?}, not {want:?}")
    });
    run.claim(text.contains(&format!(" {port} ")), || {
        format!("the PROXY header does not name the client's port {port}: {text:?}")
    });

    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.connect(("127.0.0.1", udp))?;
    let mut back = [0u8; 64];
    for message in [b"one".as_slice(), b"two"] {
        socket.send(message)?;
        let n = socket.recv(&mut back)?;
        let back = back.get(..n).unwrap_or_default();
        run.claim(back == message, || format!("datagram {message:?} came back as {back:?}"));
    }
    Ok(())
}

/// Sends bytes, says it is done, and returns all that comes back with the
/// port it was sent from.
fn tcp_round(port: u16, bytes: &[u8]) -> Result<(Vec<u8>, u16)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let from = stream.local_addr()?.port();
    stream.write_all(bytes)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    Ok((read_all(&mut stream), from))
}
