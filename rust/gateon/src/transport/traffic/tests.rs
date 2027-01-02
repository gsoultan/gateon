// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Requests all the way from a client to a backend and back, through what
//! their route has set up for them.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use beerus::Result;
use gateon_proto::v1;
use kinetio::net::{TcpListener, TcpStream};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{Config, CoreServer, HeaderList, Request, Response, Service, StatusCode};

use super::Traffic;
use crate::config::Env;
use crate::domain::fail::invalid;
use crate::domain::network::Network;
use crate::scratch;
use crate::usecase::object_tests::{entrypoint, middleware, route, service, started_in};
use crate::usecase::{Control, Note};

/// A backend that keeps what it is asked, and does what the path says.
#[derive(Clone, Default)]
pub(super) struct Origin {
    pub(super) asked: Rc<RefCell<Vec<String>>>,
    /// The headers of the last request, a line for each.
    pub(super) shown: Rc<RefCell<String>>,
    /// How many requests it fails before it does what it should.
    pub(super) failing: Rc<Cell<u32>>,
    /// The headers and the pieces of every answer, if they are given.
    pub(super) given: Rc<RefCell<Option<Given>>>,
}

/// The headers of an answer, and the pieces of its body.
pub(super) type Given = (Vec<(&'static str, &'static str)>, Vec<Vec<u8>>);

impl Service for Origin {
    async fn call(&self, _: Request<'_>) -> Response {
        Response::new(StatusCode::NOT_FOUND)
    }

    fn is_stream(&self, _: &Request<'_>) -> bool {
        true
    }

    async fn call_stream(&self, req: Request<'_>, mut body: BodyReader, mut answer: ResponseWriter) {
        let mut sent = Vec::new();
        while let Ok(1..) = body.read(&mut sent).await {}
        let sent = String::from_utf8_lossy(&sent).into_owned();
        self.asked.borrow_mut().push(format!("{} {} {sent}", req.method().as_str(), req.path()));
        *self.shown.borrow_mut() = req
            .headers()
            .iter()
            .map(|h| format!("{}: {}\n", h.name, String::from_utf8_lossy(h.value)).to_ascii_lowercase())
            .collect();
        let mut headers = HeaderList::new();
        if req.header("upgrade").is_some() {
            return say_back(body, answer).await;
        }
        if self.failing.get() > 0 {
            self.failing.set(self.failing.get() - 1);
            return answer.respond(StatusCode::SERVICE_UNAVAILABLE, headers);
        }
        let given = self.given.borrow().clone();
        if let Some(given) = given {
            return give(given, answer).await;
        }
        let _ = headers.insert("content-type", "text/plain");
        let _ = headers.insert("etag", "\"1\"");
        if req.path().contains("private") {
            let _ = headers.insert("cache-control", "private");
        }
        if req.path().contains("open") {
            let _ = headers.insert("access-control-allow-origin", "https://its.own");
        }
        let mut text = format!("one secret of {} times", self.asked.borrow().len());
        if req.path().contains("page") {
            headers = HeaderList::new();
            let _ = headers.insert("content-type", "text/html; charset=utf-8");
            let _ = headers.insert("etag", "\"1\"");
            text = format!("<html><body>{text}</body></html>");
        }
        if req.path().contains("cut") {
            answer.send_sized_head(StatusCode::OK, headers, 1000);
            let _ = answer.write(text.as_bytes()).await;
            return answer.abort();
        }
        if req.path().contains("source") {
            text = "<html><body></body></html>".to_owned();
        }
        answer.send_sized_head(StatusCode::OK, headers, text.len() as u64);
        let _ = answer.write(text.as_bytes()).await;
        answer.finish(None);
    }
}

/// Changes the protocol, and says everything back.
async fn say_back(mut body: BodyReader, mut answer: ResponseWriter) {
    let mut headers = HeaderList::new();
    let _ = headers.insert("upgrade", "websocket");
    let _ = headers.insert("connection", "upgrade");
    answer.send_head(StatusCode::SWITCHING_PROTOCOLS, headers);
    let mut said = Vec::new();
    while let Ok(1..) = body.read(&mut said).await {
        if answer.write_vec(&mut said).await.is_err() {
            return;
        }
        said.clear();
    }
    answer.finish(None);
}

async fn give((names, pieces): Given, mut answer: ResponseWriter) {
    let mut headers = HeaderList::new();
    for (name, value) in names {
        let _ = headers.insert(name, value);
    }
    answer.send_head(StatusCode::OK, headers);
    for piece in pieces {
        let _ = answer.write(&piece).await;
    }
    answer.finish(None);
}

/// Nothing is the management API's here.
pub(super) struct NoGate;

impl Service for NoGate {
    async fn call(&self, _: Request<'_>) -> Response {
        Response::new(StatusCode::NOT_FOUND)
    }
}

/// What a middleware is called, its kind and its settings.
pub(super) type Set<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

/// Runs `test` against a gateway with a route `/r` that has all of these.
pub(super) fn with(middlewares: &[Set<'_>], test: impl AsyncFnOnce(SocketAddr, Origin) -> Result<()>) -> Result<()> {
    with_all(|_| Ok(()), middlewares, async |to, Around { origin, .. }| test(to, origin).await)
}

/// What is around a gateway.
pub(super) struct Around {
    pub(super) origin: Origin,
    pub(super) control: Arc<Control>,
    pub(super) traffic: Rc<Traffic>,
}

/// The same with a gateway that `set` has set up, and that believes this
/// host who a client is.
pub(super) fn with_all(
    set: impl FnOnce(&Control) -> Result<()>,
    middlewares: &[Set<'_>],
    test: impl AsyncFnOnce(SocketAddr, Around) -> Result<()>,
) -> Result<()> {
    with_env(|_| (), set, middlewares, test)
}

/// The same in an environment that is changed so.
pub(super) fn with_env(
    change: impl FnOnce(&mut Env),
    set: impl FnOnce(&Control) -> Result<()>,
    middlewares: &[Set<'_>],
    test: impl AsyncFnOnce(SocketAddr, Around) -> Result<()>,
) -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started_in(&dir, |env| {
        env.trusted_proxies = Network::parse("127.0.0.1").into_iter().collect();
        change(env);
    })?;
    set(&control)?;
    kinetio::block_on(async {
        let (origin, backend, web) = (Origin::default(), TcpListener::bind("127.0.0.1:0")?, TcpListener::bind("127.0.0.1:0")?);
        let address = web.local_addr()?;
        control.save_object(service("app", &format!("http://{}", backend.local_addr()?)), true)?;
        control.save_object(entrypoint("web", &address.to_string()), true)?;
        for (id, kind, config) in middlewares {
            control.save_object(middleware(id, kind, config), true)?;
        }
        let names: Vec<_> = middlewares.iter().map(|(id, ..)| *id).collect();
        control.save_object(route("r", "app", &names), true)?;
        let door = control.doors().into_iter().next().ok_or_else(|| invalid("there is no entrypoint"))?;
        let traffic = Rc::new(Traffic::new(control.clone()));
        let gateway = traffic.clone().serve(door, NoGate);
        let of = origin.clone();
        let served = [
            kinetio::spawn(async move { drop(CoreServer::new(of, Config::default()).listen(backend).serve().await) }),
            kinetio::spawn(async move { drop(CoreServer::new(gateway, Config::default()).listen(web).serve().await) }),
        ];
        let done = test(address, Around { origin, control, traffic }).await;
        served.iter().for_each(kinetio::JoinHandle::abort);
        done
    })
}

/// The head of an answer in small letters, and what comes after it.
pub(super) async fn ask(to: SocketAddr, head: &str, body: &str) -> Result<(String, Vec<u8>)> {
    ask_exactly(to, head, body).await.map(|(head, rest)| (head.to_ascii_lowercase(), rest))
}

/// The same with the head as it came, but for the names in it.
pub(super) async fn ask_exactly(to: SocketAddr, head: &str, body: &str) -> Result<(String, Vec<u8>)> {
    let stream = TcpStream::connect(to).await?;
    let length = if body.is_empty() { String::new() } else { format!("Content-Length: {}\r\n", body.len()) };
    let (line, headers) = head.split_once('\n').unwrap_or((head, ""));
    let headers: String = headers.lines().map(|header| format!("{}\r\n", header.trim())).collect();
    let host = if headers.starts_with("Host:") { "" } else { "Host: a.example\r\n" };
    let text = format!("{line} HTTP/1.1\r\n{host}Connection: close\r\n{headers}{length}\r\n{body}");
    stream.write_all(text.into_bytes()).await.0?;
    let mut all = Vec::new();
    loop {
        let (read, piece) = stream.read(Vec::with_capacity(4096)).await;
        if read? == 0 {
            break;
        }
        all.extend_from_slice(&piece);
    }
    let end = all.windows(4).position(|four| four == b"\r\n\r\n").ok_or_else(|| invalid("there is no head"))?;
    let rest = all.split_off(end + 4);
    let small = |line: &str| match line.split_once(':') {
        Some((name, value)) => format!("{}:{value}", name.to_ascii_lowercase()),
        None => line.to_owned(),
    };
    Ok((String::from_utf8_lossy(&all).split("\r\n").map(small).collect::<Vec<_>>().join("\r\n"), rest))
}

#[test]
fn an_answer_is_kept_and_everything_else_still_happens_to_it() -> Result<()> {
    let hide: Set<'_> = ("hide", "transform", &[("response_search", "secret"), ("response_replace", "word")]);
    let all = [("keep", "cache", &[("ttl_seconds", "60")][..]), hide, ("door", "ipfilter", &[("deny_list", "192.0.2.0/24")])];
    with(&all, async |to, origin| {
        let (head, body) = ask(to, "GET /r/a", "").await?;
        assert!(head.starts_with("http/1.1 200") && !head.contains("\r\nage:") && !head.contains("etag"), "{head}");
        assert_eq!(String::from_utf8_lossy(&body), "one word of 1 times");
        let (head, body) = ask(to, "GET /r/a", "").await?;
        assert!(head.contains("\r\nage: 0\r\n") && head.contains("\r\ncontent-length: 19\r\n"), "{head}");
        assert_eq!(String::from_utf8_lossy(&body), "one word of 1 times");
        let (head, body) = ask(to, "HEAD /r/a", "").await?;
        assert!(head.contains("\r\nage: 0\r\n") && body.is_empty(), "{head}");
        // What is one client's, is cut off, or is asked for otherwise, is
        // not given to another.
        for path in ["GET /r/a?b", "GET /r/private", "GET /r/private", "GET /r/cut", "GET /r/cut", "GET /r/a\nCookie: a=1"] {
            let before = origin.asked.borrow().len();
            let _ = ask(to, path, "").await?;
            assert_eq!(origin.asked.borrow().len(), before + 1, "{path}");
        }
        Ok(())
    })
}

#[test]
fn a_request_is_sent_again_only_when_that_does_no_harm() -> Result<()> {
    with(&[("again", "retry", &[("attempts", "3")])], async |to, origin| {
        origin.failing.set(2);
        let (head, _) = ask(to, "PUT /r/a", "body").await?;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert_eq!(*origin.asked.borrow(), ["PUT /r/a body"; 3]);
        origin.failing.set(9);
        let (head, _) = ask(to, "PUT /r/a", "body").await?;
        assert!(head.starts_with("http/1.1 503"), "{head}");
        assert_eq!(origin.asked.borrow().len(), 6);
        let (head, _) = ask(to, "POST /r/a", "body").await?;
        assert!(head.starts_with("http/1.1 503") && origin.asked.borrow().len() == 7, "{head}");
        Ok(())
    })
}

#[test]
fn a_service_that_fails_is_left_alone_for_a_while() -> Result<()> {
    let config = [("min_requests", "2"), ("error_threshold", "0.5"), ("sleep_window", "60s")];
    with(
        &[("open", "circuit_breaker", &config), ("small", "buffering", &[("max_request_body_bytes", "3")])],
        async |to, origin| {
            // What the gateway refuses itself says nothing of the service.
            for _ in 0..4 {
                let (head, _) = ask(to, "POST /r/a", "much").await?;
                assert!(head.starts_with("http/1.1 413"), "{head}");
            }
            origin.failing.set(9);
            for _ in 0..3 {
                let _ = ask(to, "GET /r/a", "").await?;
            }
            let (head, body) = ask(to, "GET /r/a", "").await?;
            assert!(head.starts_with("http/1.1 503") && head.contains("\r\nretry-after: 60\r\n"), "{head}");
            assert!(String::from_utf8_lossy(&body).contains("circuit open"));
            assert_eq!(origin.asked.borrow().len(), 2);
            Ok(())
        },
    )
}

#[test]
fn a_page_of_another_site_reads_what_anybody_may() -> Result<()> {
    with(&[("one", "ratelimit", &[("requests_per_minute", "1"), ("burst", "4")])], async |to, origin| {
        let allowed = "\r\naccess-control-allow-origin: https://a.b\r\n";
        let (head, _) = ask(to, "GET /r/a\nOrigin: https://a.b", "").await?;
        assert!(head.contains(allowed) && !head.contains("credentials"), "{head}");
        let (head, _) = ask(to, "GET /r/a", "").await?;
        assert!(head.contains("\r\nvary: origin\r\n") && !head.contains("access-control"), "{head}");
        // The backend's own word counts.
        let (head, _) = ask(to, "GET /r/open\nOrigin: https://a.b", "").await?;
        assert!(head.contains("\r\naccess-control-allow-origin: https://its.own\r\n") && !head.contains(allowed), "{head}");
        let asks = "OPTIONS /r/a\nOrigin: https://a.b\nAccess-Control-Request-Method: PUT";
        for (reached, kept) in [(4, "max-age: 86400"), (4, "retry-after")] {
            let (head, body) = ask(to, asks, "").await?;
            assert!(head.starts_with("http/1.1 204") && head.contains(allowed) && head.contains(kept), "{head}");
            assert!(body.is_empty() && !head.contains("content-length"), "{head}");
            // The second is over the limit, and its answer is no way around
            // that.
            assert_eq!(origin.asked.borrow().len(), reached);
        }
        Ok(())
    })
}

#[test]
fn a_call_from_a_page_is_one_to_a_grpc_service() -> Result<()> {
    with(&[("web", "grpcweb", &[])], async |to, origin| {
        let (head, _) = ask(to, "POST /r/a\nContent-Type: application/grpc-web-text+proto", "aGVsbG8=").await?;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert_eq!(*origin.asked.borrow(), ["POST /r/a hello"]);
        Ok(())
    })
}

#[test]
fn a_large_answer_is_smaller_on_the_wire() -> Result<()> {
    with(&[("small", "compress", &[("min_response_body_bytes", "1")])], async |to, _| {
        let (head, body) = ask(to, "GET /r/a\nAccept-Encoding: gzip", "").await?;
        assert!(head.contains("\r\ncontent-encoding: gzip\r\n") && head.contains("\r\netag: w/\"1\"\r\n"), "{head}");
        assert!(head.contains(&format!("\r\ncontent-length: {}\r\n", body.len())) && body.starts_with(&[0x1f, 0x8b]), "{head}");
        let (head, body) = ask(to, "HEAD /r/a\nAccept-Encoding: gzip", "").await?;
        assert!(head.contains("\r\ncontent-encoding: gzip\r\n") && !head.contains("content-length") && body.is_empty(), "{head}");
        Ok(())
    })
}

#[test]
fn a_request_in_flight_has_its_place_until_it_is_over() -> Result<()> {
    with(&[("few", "inflightreq", &[("amount", "1")])], async |to, _| {
        for _ in 0..3 {
            let (head, _) = ask(to, "GET /r/a", "").await?;
            assert!(head.starts_with("http/1.1 200"), "{head}");
            kinetio::time::sleep(Duration::from_millis(1)).await;
        }
        Ok(())
    })
}

#[test]
fn one_client_has_its_limits_on_every_route_and_on_none() -> Result<()> {
    let change = |env: &mut Env| (env.traffic.at_once, env.traffic.rate, env.traffic.most_body) = (Some(1), Some((1, 4)), 5);
    with_env(
        change,
        |_| Ok(()),
        &[],
        async |to, _| {
            let from = |ip: &str, path: &str| format!("POST {path}\nX-Forwarded-For: {ip}");
            let (head, _) = ask(to, &from("192.0.2.1", "/r/a"), "123456").await?;
            assert!(head.starts_with("http/1.1 413"), "{head}");
            // What goes on is open as long as it does.
            let talk = TcpStream::connect(to).await?;
            let text =
                "GET /r/a HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 192.0.2.1\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
            talk.write_all(text.as_bytes().to_vec()).await.0?;
            let (read, said) = talk.read(Vec::with_capacity(1024)).await;
            assert!(read? > 0 && said.starts_with(b"HTTP/1.1 101"));
            let (head, body) = ask(to, &from("192.0.2.1", "/r/a"), "").await?;
            assert!(head.starts_with("http/1.1 429") && !head.contains("retry-after"), "{head}");
            assert!(String::from_utf8_lossy(&body).contains("too many connections from this IP"));
            let (head, _) = ask(to, &from("192.0.2.2", "/r/a"), "12345").await?;
            assert!(head.starts_with("http/1.1 200"), "another one is not in its way: {head}");
            drop(talk);
            // A path that nobody serves counts like any other.
            for status in ["404", "404", "404", "404", "429"] {
                let (head, _) = ask(to, &from("192.0.2.3", "/nobody"), "").await?;
                assert!(head.starts_with(&format!("http/1.1 {status}")), "{status} {head}");
                assert_eq!(head.contains("\r\nretry-after: 1\r\n"), status == "429");
            }
            Ok(())
        },
    )
}

#[test]
fn who_comes_without_tls_is_sent_on_as_long_as_that_is_set() -> Result<()> {
    let set = |is_on| v1::GlobalConfig {
        tls: Some(v1::TlsConfig { auto_redirect: is_on, ..v1::TlsConfig::default() }),
        management: Some(v1::ManagementConfig { allow_public_management: true, ..v1::ManagementConfig::default() }),
        ..v1::GlobalConfig::default()
    };
    let save = |control: &Control, is_on| {
        let ip = std::net::Ipv4Addr::LOCALHOST.into();
        let note = Note { who: "a".into(), ip, action: "update", resource: "settings", details: String::new() };
        control.save_settings(set(is_on), true, note)
    };
    let begin = |control: &Control| {
        let tls = Some(v1::TlsConfig { enabled: true, ..v1::TlsConfig::default() });
        control.save_object(v1::EntryPoint { tls, ..entrypoint("websecure", "127.0.0.1:8443") }, true)?;
        save(control, true)
    };
    with_all(begin, &[], async |to, Around { origin, control, .. }| {
        // Neither the dashboard nor a probe is an exception.
        for path in ["/r/a?b=c%20d", "/r/a%2Fb", "/v1/status", "/healthz"] {
            for method in ["GET", "POST", "OPTIONS"] {
                let (head, _) = ask(to, &format!("{method} {path}"), "").await?;
                let there = format!("\r\nlocation: https://a.example:8443{}\r\n", path.to_ascii_lowercase());
                assert!(head.starts_with("http/1.1 307") && head.contains(&there), "{head}");
            }
        }
        assert!(origin.asked.borrow().is_empty(), "nothing has come to the backend without TLS");
        // A proxy in front has ended the TLS.
        let (head, _) = ask(to, "GET /r/a\nX-Forwarded-Proto: https", "").await?;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        save(&control, false)?;
        let (head, _) = ask(to, "GET /r/a", "").await?;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        Ok(())
    })
}
