// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the gate lets through, and how it says no, over a real connection.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::rc::Rc;
use std::time::{Duration, Instant};

use beerus::{App, Error, Logger, Result, Stop, grpcx};
use gateon_proto::v1;
use kinetio::net::TcpListener;

use crate::config::{Env, Files, Management};
use crate::data::traces;
use crate::domain::network::Network;
use crate::scratch;
use crate::usecase::Control;
use crate::usecase::first_run_tests::{env, signed_in};

const LOGIN: &str = "/gateon.v1.ApiService/Login";

/// Runs `check` against the gate of a gateway nobody has set up, whose
/// environment `change` changes.
pub(super) fn gated(change: impl FnOnce(&mut Env), check: impl FnOnce(SocketAddr) -> Result<()>) -> Result<()> {
    gated_with(change, |addr, _| check(addr))
}

/// The same, for a check that does something behind the gate too.
pub(super) fn gated_with(change: impl FnOnce(&mut Env), check: impl FnOnce(SocketAddr, &Control) -> Result<()>) -> Result<()> {
    let dir = scratch::Dir::new()?;
    let mut env = env(dir.path())?;
    change(&mut env);
    super::register();
    let control = Control::open(env)?;
    control.logger().info("this gateway is tried out", &[]);
    let management = Management::of(control.env(), control.config().management.as_ref())?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    drop(listener);
    let stop = Stop::new();
    let (stopped, served) = (stop.clone(), control.clone());
    let server = std::thread::spawn(move || {
        beerus::serve_until(1, stopped, false, |_| {
            let app = App::new("test").logger(Logger::discard());
            let service = super::service(&served, &Rc::new(management.clone()), &Logger::discard());
            match (service, TcpListener::bind_reuseport(addr)) {
                (Ok(service), Ok(listener)) => app.server(grpcx::Server::on(listener, service)),
                _ => app,
            }
        })
    });
    for _ in 0..200 {
        if TcpStream::connect(addr).is_ok() {
            break;
        }
        std::thread::yield_now();
        std::thread::park_timeout(Duration::from_millis(10));
    }
    let checked = check(addr, &control);
    stop.stop();
    server.join().map_err(|_| Error::internal_msg("the server panicked"))??;
    checked
}

/// Sends a request's line and headers and body; answers its status and the
/// whole text.
pub(super) fn ask(addr: SocketAddr, line: &str, headers: &[(&str, &str)], body: &str) -> Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut text = format!("{line} HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n");
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    if !headers.iter().any(|(name, _)| *name == "content-length") {
        text.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    stream.write_all(format!("{text}\r\n{body}").as_bytes())?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer)?;
    let answer = String::from_utf8_lossy(&answer).into_owned();
    let status = answer.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    Ok((status, answer))
}

/// A request's line, its headers, and the status it gets.
type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], u16);

const JSON: (&str, &str) = ("content-type", "application/json");

#[test]
fn a_request_is_judged_by_its_shape_before_anything_else() -> Result<()> {
    gated(
        |_| {},
        |addr| {
            let own = format!("http://{addr}");
            let cases: &[Case<'_>] = &[
                ("GET /healthz", &[], 200),
                ("GET /v1/me", &[], 401),
                ("GET /v1/nothing-here", &[], 401),
                ("GET /v1/routes/..;/me", &[], 400),
                ("GET /v1//me", &[], 400),
                ("GET /v1/%2e%2e/me", &[], 400),
                ("OPTIONS /v1/me", &[("origin", "https://evil.example"), ("access-control-request-method", "PUT")], 405),
                ("POST /v1/login", &[("content-type", "text/plain")], 415),
                ("POST /v1/login", &[("content-type", "multipart/form-data")], 415),
                ("POST /v1/login", &[JSON, ("origin", "https://evil.example")], 403),
                ("POST /v1/login", &[JSON, ("origin", "null")], 403),
                ("POST /v1/login", &[JSON, ("sec-fetch-site", "same-site")], 403),
                ("POST /v1/login", &[JSON, ("sec-fetch-site", "cross-site"), ("origin", &own)], 403),
                ("POST /v1/login", &[JSON, ("content-length", "70000")], 413),
                ("POST /v1/login", &[JSON, ("origin", &own)], 503),
                ("PUT /v1/tls-options", &[JSON, ("origin", &own)], 401),
                // Turned away before its body, which never comes.
                ("PUT /v1/tls-options", &[JSON, ("authorization", "Bearer x"), ("content-length", "70000")], 503),
            ];
            for (line, headers, status) in cases {
                let body = if headers.iter().any(|(n, _)| *n == "content-length") { "" } else { "{}" };
                let (told, text) = ask(addr, line, headers, if line.starts_with("GET") { "" } else { body })?;
                assert_eq!(told, *status, "{line} {headers:?}: {text}");
                assert!(!line.contains("/v1/") || text.contains("cache-control: no-store"), "{line}: {text}");
                assert!(!text.to_lowercase().contains("access-control-allow"), "{line}: {text}");
            }
            Ok(())
        },
    )
}

#[test]
fn a_refusal_speaks_the_protocol_of_the_request() -> Result<()> {
    gated(
        |_| {},
        |addr| {
            let list = "POST /gateon.v1.ApiService/ListUsers";
            let (status, text) = ask(addr, list, &[JSON], "{}")?;
            assert!(status == 401 && text.contains(r#"{"code":"unauthenticated","#), "{text}");
            let (status, text) = ask(addr, list, &[("content-type", "application/grpc-web+proto")], "")?;
            assert!(status == 200 && text.contains("grpc-status: 16"), "{text}");
            let (status, text) = ask(addr, "GET /v1/users", &[], "")?;
            assert!(status == 401 && text.contains(r#"{"error":""#) && text.contains("x-request-id"), "{text}");
            Ok(())
        },
    )
}

#[test]
fn the_pages_of_a_site_that_is_named_may_use_the_api() -> Result<()> {
    let config = r#"{"management": {"cors": {"allowed_origins": ["https://ops.example"], "allowed_methods": ["GET", "POST"],
        "exposed_headers": ["X-Request-Id", "grpc-status"], "max_age": 60}}}"#;
    let change = |env: &mut Env| {
        let _ = std::fs::write(&env.files.global, config);
        env.management.has_credentials = true;
    };
    gated(change, |addr| {
        let (site, other) = (("origin", "https://ops.example"), ("origin", "https://evil.example"));
        let wants = |method| ("access-control-request-method", method);
        let names = ("access-control-request-headers", "authorization,content-type");
        let (status, text) = ask(addr, "OPTIONS /v1/me", &[site, wants("POST"), names], "")?;
        assert_eq!(status, 204, "{text}");
        for told in [
            "access-control-allow-origin: https://ops.example",
            "access-control-allow-methods: post",
            "access-control-allow-headers: authorization,content-type",
            "access-control-allow-credentials: true",
            "access-control-max-age: 60",
        ] {
            assert!(text.to_lowercase().contains(told), "{told}: {text}");
        }
        for asked in [&[other, wants("POST")][..], &[site, wants("DELETE")]] {
            let (status, text) = ask(addr, "OPTIONS /v1/me", asked, "")?;
            assert!(status == 405 && !text.to_lowercase().contains("access-control-"), "{asked:?}: {text}");
        }
        assert_eq!(ask(addr, "OPTIONS /v1/me", &[site], "")?.0, 405);
        // The page may read that it has to sign in, and why.
        for (line, body) in [("GET /v1/me", ""), ("POST /v1/login", "{}")] {
            let text = ask(addr, line, &[site, JSON], body)?.1.to_lowercase();
            assert!(text.contains("access-control-allow-origin: https://ops.example\r\n"), "{text}");
            assert!(text.contains("access-control-expose-headers: grpc-status, grpc-message, grpc-encoding, x-request-id\r\n"));
            assert!(text.contains("\r\nvary: origin\r\n"), "{text}");
            let text = ask(addr, line, &[other, JSON], body)?.1.to_lowercase();
            assert!(!text.contains("access-control-") && text.contains("\r\nvary: origin\r\n"), "{text}");
        }
        Ok(())
    })
}

#[test]
fn a_browser_is_told_nothing_where_it_may_not_connect_from() -> Result<()> {
    let change = |env: &mut Env| {
        env.management.origins = Some("https://ops.example".into());
        env.management.allowed_ips = Some("192.0.2.1".into());
    };
    gated(change, |addr| {
        let asked = [("origin", "https://ops.example"), ("access-control-request-method", "GET")];
        let (status, text) = ask(addr, "OPTIONS /v1/me", &asked, "")?;
        assert!(status == 403 && !text.to_lowercase().contains("access-control-"), "{text}");
        Ok(())
    })
}

#[test]
fn every_answer_tells_a_browser_what_not_to_do() -> Result<()> {
    let secure = ("x-forwarded-proto", "https");
    let check = |addr: SocketAddr, is_secure: bool| -> Result<()> {
        for line in ["GET /", "GET /v1/me", "POST /v1/login", "OPTIONS /"] {
            let (_, text) = ask(addr, line, &[secure, JSON], "")?;
            assert!(text.contains("content-security-policy: default-src 'self';"), "{line}: {text}");
            assert!(text.contains("x-content-type-options: nosniff"), "{line}: {text}");
            // Who is no proxy of ours may claim what it likes.
            assert_eq!(text.contains("strict-transport-security: "), is_secure, "{line}: {text}");
        }
        Ok(())
    };
    gated(|_| {}, |addr| check(addr, false))?;
    gated(|env| env.trusted_proxies.extend(Network::parse("127.0.0.1")), |addr| check(addr, true))
}

#[test]
fn guesses_share_one_budget_whatever_the_protocol() -> Result<()> {
    gated(
        |env| env.sign_ins_per_minute = 3,
        |addr| {
            for line in ["POST /v1/login", &format!("POST {LOGIN}"), "POST /v1/auth/2fa/verify"] {
                let (status, text) = ask(addr, line, &[JSON], "{}")?;
                assert_ne!(status, 429, "{line}: {text}");
            }
            for line in ["POST /v1/login", &format!("POST {LOGIN}"), "POST /v1/setup"] {
                let (status, text) = ask(addr, line, &[JSON], "{}")?;
                assert!(status == 429 && text.contains("retry-after: "), "{line}: {text}");
            }
            // Asking whether setup is due is no guess.
            assert_eq!(ask(addr, "GET /v1/setup/required", &[], "")?.0, 200);
            Ok(())
        },
    )
}

#[test]
fn only_those_who_may_connect_are_answered() -> Result<()> {
    gated(
        |env| env.management.allowed_ips = Some("192.0.2.0/24".into()),
        |addr| {
            assert_eq!(ask(addr, "GET /healthz", &[], "")?.0, 403);
            Ok(())
        },
    )?;
    gated(
        |env| env.management.host = Some("admin.example".into()),
        |addr| {
            // A page that made its own name point here still sends that name.
            assert_eq!(ask(addr, "GET /v1/setup/required", &[], "")?.0, 403);
            Ok(())
        },
    )
}

/// Sets a gateway up in `dir`; answers the header of a viewer's session.
pub(super) fn set_up(dir: &scratch::Dir) -> Result<String> {
    let control = Control::open(env(dir.path())?)?;
    let setup = v1::SetupRequest {
        admin_username: "root".into(),
        admin_password: "Conform-Passw0rd!".into(),
        paseto_secret: "0123456789abcdef0123456789abcdef".into(),
        setup_token: control.setup_token().unwrap_or_default(),
        ..v1::SetupRequest::default()
    };
    control.setup(&setup)?;
    Ok(format!("Bearer {}", signed_in(&control, "vic", "viewer")?))
}

/// Lives where [`set_up`] did.
pub(super) fn move_in(dir: &scratch::Dir) -> impl FnOnce(&mut Env) {
    let home = dir.path().to_owned();
    move |env| (env.data_dir, env.files) = (home.clone(), Files::find(|_, name| home.join(name)))
}

/// What comes until the gateway ends it, which it does soon.
pub(super) fn to_its_end(stream: &mut TcpStream) -> Result<String> {
    let (mut seen, mut part, started) = (String::new(), [0; 4096], Instant::now());
    loop {
        assert!(started.elapsed() < Duration::from_secs(10), "it goes on");
        match stream.read(&mut part)? {
            0 => return Ok(seen),
            read => seen.push_str(&String::from_utf8_lossy(part.get(..read).unwrap_or_default())),
        }
    }
}

/// What somebody who watches `path` is told until they are signed out.
fn watched(path: &str) -> Result<String> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    let mut told = String::new();
    gated(move_in(&dir), |addr| {
        let credentials = [JSON, ("authorization", caller.as_str())];
        let mut watching = TcpStream::connect(addr)?;
        watching.set_read_timeout(Some(Duration::from_secs(10)))?;
        let request = format!("GET {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: {caller}\r\nconnection: close\r\n\r\n");
        watching.write_all(request.as_bytes())?;
        let mut head = [0; 2048];
        let read = watching.read(&mut head)?;
        let head = String::from_utf8_lossy(head.get(..read).unwrap_or_default()).into_owned();
        assert!(head.starts_with("HTTP/1.1 200") && head.contains("text/event-stream"), "{head}");

        let wrong = r#"{"username": "mallory", "password": "guess"}"#;
        assert_eq!(ask(addr, "POST /v1/login", &[JSON], wrong)?.0, 401);
        let (status, listed) = ask(addr, "GET /v1/audit/logs?search=LOGIN_FAILED", &credentials, "")?;
        assert!(status == 200 && listed.contains(r#""userId":"mallory""#) && listed.contains(r#""totalCount":1"#), "{listed}");
        let (status, _) = ask(addr, "GET /v1/audit/verify", &credentials, "")?;
        assert_eq!(status, 403);
        assert_eq!(ask(addr, "POST /v1/logout", &credentials, "{}")?.0, 200);
        // The gateway ends it, or this times out.
        let seen = to_its_end(&mut watching)?;
        assert!(seen.contains(r#""userId":"mallory""#) && seen.contains(r#""action":"logout""#), "{seen}");
        told = seen;
        Ok(())
    })?;
    Ok(told)
}

#[test]
fn who_watches_the_trail_sees_it_until_they_are_signed_out() -> Result<()> {
    watched("/v1/audit/logs/watch").map(drop)
}

#[test]
fn nobody_watches_longer_than_they_may() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    let home = move_in(&dir);
    gated(
        |env| {
            home(env);
            env.traffic.longest_stream = Some(Duration::from_millis(300));
        },
        |addr| {
            let mut watching = TcpStream::connect(addr)?;
            watching.set_read_timeout(Some(Duration::from_secs(10)))?;
            watching.write_all(
                format!("GET /v1/watch HTTP/1.1\r\nhost: {addr}\r\nauthorization: {caller}\r\nconnection: close\r\n\r\n")
                    .as_bytes(),
            )?;
            assert!(to_its_end(&mut watching)?.starts_with("HTTP/1.1 200"));
            Ok(())
        },
    )
}

#[test]
fn who_watches_everything_gets_the_numbers_too() -> Result<()> {
    let told = watched("/v1/watch")?;
    let of = |kind: &str| told.lines().filter(|line| line.starts_with(&format!(r#"data: {{"type":"{kind}","data":{{"#))).count();
    assert!(of("audit") >= 2 && of("metrics") >= 1, "{told}");
    // They come every few seconds, not each time the trail is looked at, and
    // what was told once is not told again.
    assert!(of("metrics") == 1 && told.matches(r#""userId":"mallory""#).count() == 1, "{told}");
    Ok(())
}

#[test]
fn who_may_not_send_a_certificate_is_told_so_and_nothing_else() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    gated(move_in(&dir), |addr| {
        let form = ("content-type", "multipart/form-data; boundary=x");
        for (line, kind, body) in [
            ("POST /v1/certs/upload", form, "no form at all"),
            ("POST /v1/certs/paste", JSON, "no JSON at all"),
            ("PUT /v1/services", JSON, "no JSON at all"),
        ] {
            let (told, text) = ask(addr, line, &[kind, ("authorization", &caller)], body)?;
            assert_eq!(told, 403, "{line}: {text}");
        }
        Ok(())
    })
}

#[test]
fn a_session_opens_what_its_role_allows_on_every_protocol() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let caller = set_up(&dir)?;
    gated(move_in(&dir), |addr| {
        for (line, status) in [
            ("GET /v1/routes", 200),
            ("POST /gateon.v1.ApiService/ListRoutes", 200),
            ("GET /v1/users", 403),
            ("POST /gateon.v1.ApiService/ListUsers", 403),
            ("PUT /v1/tls-options", 403),
            ("GET /v1/global", 200),
            ("PUT /v1/global", 403),
            ("PUT /v1/config", 403),
            ("POST /gateon.v1.ApiService/UpdateGlobalConfig", 403),
            ("GET /v1/config/export", 403),
            ("POST /v1/config/import", 403),
            ("POST /v1/config/import?dry_run=true", 403),
            ("POST /v1/config/validate", 403),
            ("POST /gateon.v1.ApiService/UpdateTLSOption", 403),
            ("POST /gateon.v1.ApiService/DeleteTLSOption", 403),
            ("GET /v1/nothing-here", 404),
            ("POST /v1/nothing-here", 404),
            ("PATCH /v1/routes", 405),
            ("POST /v1/logout", 200),
            ("GET /v1/routes", 401),
            ("POST /gateon.v1.ApiService/ListRoutes", 401),
        ] {
            let body = if line.starts_with("GET") { "" } else { "{}" };
            let (told, text) = ask(addr, line, &[JSON, ("authorization", &caller)], body)?;
            assert_eq!(told, status, "{line}: {text}");
            assert!(text.contains("content-type: application/json"), "{line}: {text}");
        }
        Ok(())
    })
}

#[test]
fn a_database_is_kept_from_those_who_may_send_one() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let viewer = set_up(&dir)?;
    let operator = {
        let control = Control::open(env(dir.path())?)?;
        format!("Bearer {}", signed_in(&control, "olga", "operator")?)
    };
    gated(move_in(&dir), |addr| {
        let send = |caller: &str, kind: &str, padding: usize| {
            let database = crate::data::geoip::tests::empty(kind);
            let mut body = b"--x\r\ncontent-disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\n".to_vec();
            body.extend(std::iter::repeat_n(0, padding));
            body.extend(database);
            body.extend(b"\r\n--x--\r\n");
            let mut stream = TcpStream::connect(addr)?;
            stream.set_read_timeout(Some(Duration::from_secs(10)))?;
            let head = format!(
                "POST /v1/geoip/upload HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\nauthorization: {caller}\r\n\
                 content-type: multipart/form-data; boundary=x\r\ncontent-length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes())?;
            // Whoever is refused may be told before all of it is sent.
            let _ = stream.write_all(&body);
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer);
            Ok::<_, Error>(answer)
        };
        let kept = |name: &str| dir.path().join("geoip").join(name);
        let status = |caller: &str| ask(addr, "GET /v1/geoip/status", &[("authorization", caller)], "").map(|(_, text)| text);
        assert!(status(&viewer)?.contains(r#""exists":false"#));
        assert!(send(&viewer, "GeoLite2-City", 0)?.starts_with("HTTP/1.1 403") && !kept("").exists());
        assert!(send(&operator, "GeoIP2-Domain", 0)?.starts_with("HTTP/1.1 400"));
        // More than any other body may hold.
        let answer = send(&operator, "GeoLite2-City", 11 * 1024 * 1024)?;
        assert!(answer.starts_with("HTTP/1.1 200") && answer.contains("geoip/GeoLite2-City.mmdb"), "{answer}");
        assert!(std::fs::metadata(kept("GeoLite2-City.mmdb"))?.len() > 11 * 1024 * 1024);
        assert!(!kept(".upload.partial").exists());
        assert!(status(&viewer)?.contains(r#""exists":true"#));
        Ok(())
    })
}

#[test]
fn only_a_token_made_for_it_or_a_session_reads_the_metrics() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let viewer = set_up(&dir)?;
    let (made, id) = {
        let control = Control::open(env(dir.path())?)?;
        let make = |name: &str| v1::CreateApiTokenRequest { name: name.into(), scopes: vec!["metrics:read".into()], ttl_days: 1 };
        let made = control.make_api_token(&make("prometheus"), "root")?;
        (format!("Bearer {}", made.secret), made.token.map(|t| t.id).unwrap_or_default())
    };
    gated(move_in(&dir), |addr| {
        let read = |caller: &str| ask(addr, "GET /metrics", &[("authorization", caller)], "");
        assert_eq!(ask(addr, "GET /metrics", &[], "")?.0, 401);
        assert_eq!(read(&format!("{made}x"))?.0, 401);
        for caller in [&viewer, &made] {
            let (status, text) = read(caller)?;
            assert!(
                status == 200 && text.contains("\ngateon_memory_alloc_bytes ") && text.contains("gateon_build_info{"),
                "{text}"
            );
        }
        // It opens nothing else.
        assert_eq!(ask(addr, "GET /v1/status", &[("authorization", &made)], "")?.0, 401);
        let (_, listed) = ask(addr, "GET /v1/status", &[("authorization", &viewer)], "")?;
        assert!(listed.contains(r#""status":"running""#), "{listed}");
        Control::open(env(dir.path())?)?.revoke_api_token(&id)?;
        assert_eq!(read(&made)?.0, 401);
        Ok(())
    })
}

#[test]
fn publishing_is_for_who_may_do_all_it_does() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let viewer = set_up(&dir)?;
    let root = format!("Bearer {}", signed_in(Control::open(env(dir.path())?)?.as_ref(), "rita", "admin")?);
    gated(move_in(&dir), |addr| {
        let send = |caller: &str, path: &str, body: &str| {
            ask(addr, &format!("POST {path}"), &[("authorization", caller), ("content-type", "application/json")], body)
        };
        let app = r#"{"request": {"host": "app.invalid-host", "upstreamUrl": "10.0.0.1:80", "skipDnsRecord": true}}"#;
        for path in ["/v1/publish/plan", "/v1/publish", "/gateon.v1.ApiService/PlanPublish", "/gateon.v1.ApiService/Publish"] {
            assert_eq!(send(&viewer, path, app)?.0, 403, "{path}");
            let (status, refusal) = send(&root, path, "{}")?;
            assert!(status == 400 && refusal.contains("nothing to publish"), "{path}: {status} {refusal}");
        }
        let (status, refusal) = send(&root, "/v1/publish/plan", r#"{"request": {"host": "localhost"}}"#)?;
        assert!(status == 400 && refusal.contains("not the name of a host"), "{refusal}");
        // A route that asks for a certificate it cannot have is not kept.
        let asks = r#"{"id": "r", "rule": "Host(`a.example.com`)", "serviceId": "", "tls": {"certificateSource": "CERTIFICATE_SOURCE_EXISTING"}}"#;
        let put = |headers: &[(&str, &str)], body: &str| ask(addr, "PUT /v1/routes", headers, body);
        let (status, refusal) = put(&[("authorization", &root), ("content-type", "application/json")], asks)?;
        assert!(status == 400 && refusal.contains("can be Automatic"), "{status} {refusal}");
        let file = format!(r#"{{"routes": [{asks}]}}"#);
        let (_, told) = send(&root, "/v1/config/import", &file)?;
        assert!(told.contains("can be Automatic"), "{told}");
        assert!(!ask(addr, "GET /v1/routes", &[("authorization", &root)], "")?.1.contains("a.example.com"));
        Ok(())
    })
}

#[test]
fn an_archived_hour_is_taken_away_as_it_is_or_as_lines() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let viewer = set_up(&dir)?;
    let (name, hour) = ("traces-2026-09-26T14Z.gw-1.ndjson.zst", dir.path().join("trace_archive/gw-1/2026/09/26"));
    let (live, archived) = (dir.path().join("live"), hour.join(name));
    // More than are in one piece.
    let mut lines: Vec<_> = (0..20_000).map(|n| (n, format!(r#"{{"id":"{n}"}}"#).into_bytes())).collect();
    let all: String = (0..20_000).map(|n| format!("{{\"id\":\"{n}\"}}\n")).collect();
    traces::add(&live, &mut lines, true)?;
    traces::pack(&live, &archived, 1)?;
    gated(move_in(&dir), |addr| {
        let get = |query: &str| ask(addr, &format!("GET /v1/traces/archives/{name}{query}"), &[("authorization", &viewer)], "");
        let (status, plain) = get("?format=ndjson")?;
        let has_all = |chunked: &str| all.lines().step_by(97).all(|line| chunked.contains(line));
        assert!(status == 200 && plain.contains("application/x-ndjson") && has_all(&plain), "{status}");
        assert!(plain.contains(r#"filename="traces-2026-09-26T14Z.gw-1.ndjson""#));
        let (status, packed) = get("")?;
        let length = format!("content-length: {}\r\n", std::fs::metadata(&archived)?.len());
        assert!(status == 200 && packed.contains("application/zstd"));
        assert!(packed.to_ascii_lowercase().contains(&length), "it is known how long it is");
        let line = format!("GET /v1/traces/archives/{name}");
        assert_eq!(ask(addr, &line, &[], "")?.0, 401);
        assert_eq!(ask(addr, "GET /v1/traces/archives/gateon.db", &[("authorization", &viewer)], "")?.0, 400);
        let other = line.replace("T14Z", "T15Z");
        assert_eq!(ask(addr, &other, &[("authorization", &viewer)], "")?.0, 404);
        Ok(())
    })
}
