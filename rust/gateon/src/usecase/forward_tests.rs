// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Backends that speak HTTP/2, asked as a client's request would.

use std::cell::Cell;
use std::fs;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use beerus::{Error, Logger, Result};
use gateon_proto::v1::{HealthCheckType, ProxyProtocolVersion, Service as Settings, TlsClientConfig};
use kinetio::net::{TcpListener, TcpStream};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Config, CoreServer, HeaderList, Request, Response, Service, Shutdown, StatusCode};
use kinetio_http_service::stream::exchange;
use rcgen::{CertificateParams, KeyPair};

use super::forward::{Body, Bounds, Forwarder, Gone, Heading, Passing, Sink, Trouble};
use super::health::Health;
use super::incoming::Incoming;
use super::object_tests::{route, service, started};
use super::plan::Pool;
use super::relay::relay;
use crate::data::upstream::{Limits, Upstream};
use crate::domain::balance::Backend;
use crate::domain::fields::Fields;
use crate::domain::forward::Streams;
use crate::domain::hail::Version;
use crate::scratch;

const LIMITS: Limits = Limits {
    most: 8,
    in_all: None,
    idle: Duration::from_secs(60),
    at_once: None,
    patience: Duration::ZERO,
    may_be_link_local: false,
};

/// A backend whose health service gives this status.
struct Origin(Rc<Cell<u8>>);

impl Service for Origin {
    async fn call(&self, _: Request<'_>) -> Response {
        Response::new(StatusCode::NOT_FOUND)
    }

    fn is_stream(&self, _: &Request<'_>) -> bool {
        true
    }

    async fn call_stream(&self, req: Request<'_>, mut body: BodyReader, mut answer: ResponseWriter) {
        let (mut headers, mut piece) = (HeaderList::new(), Vec::new());
        let told = |status: &'static str| {
            let mut trailers = HeaderList::new();
            let _ = trailers.insert("grpc-status", status);
            Some(trailers)
        };
        match req.path() {
            "/echo" => {
                let _ = headers.insert("x-te", req.header("te").unwrap_or("none").to_owned());
                let _ = headers.insert("x-port", req.peer().map_or(0, |peer| peer.port()).to_string());
                answer.send_head(StatusCode::OK, headers);
                while let Ok(1..) = body.read(&mut piece).await {
                    let _ = answer.write_vec(&mut piece).await;
                    piece.clear();
                }
                answer.finish(told("0"));
            }
            "/refused" => answer.respond(StatusCode::OK, told("5").unwrap_or_default()),
            "/short" => {
                answer.send_sized_head(StatusCode::OK, headers, 10);
                let _ = answer.write(b"four").await;
                answer.abort();
            }
            "/silent" => kinetio::time::sleep(Duration::from_secs(60)).await,
            "/grpc.health.v1.Health/Check" if self.0.get() > 0 => {
                while let Ok(1..) = body.read(&mut piece).await {}
                // An empty message after its five bytes, or one that names
                // the service.
                let is_right = piece == [0; 5] || piece == *b"\0\0\0\0\x06\x0a\x04cart";
                let _ = answer.write(&[0, 0, 0, 0, 2, 8, if is_right { self.0.get() } else { 0 }]).await;
                answer.finish(told("0"));
            }
            _ => answer.respond(StatusCode::OK, told("12").unwrap_or_default()),
        }
    }
}

/// A backend, for as long as the task is not aborted.
fn origin(health: &Rc<Cell<u8>>, tls: Option<ServerConfig>) -> Result<(SocketAddr, kinetio::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let (addr, health) = (listener.local_addr()?, health.clone());
    let served = kinetio::spawn(async move {
        let server = CoreServer::new(Origin(health), Config::default());
        let server = match tls {
            Some(tls) => server.listen_tls(listener, std::sync::Arc::new(tls)),
            None => server.listen(listener),
        };
        let _ = server.serve().await;
    });
    Ok((addr, served))
}

/// What came of a request.
#[derive(Default)]
struct Got {
    status: u16,
    headers: HeaderList,
    body: Vec<u8>,
}

impl Sink for Got {
    fn begin(&mut self, status: StatusCode, headers: HeaderList, _: Option<u64>) {
        (self.status, self.headers) = (status.as_u16(), headers);
    }

    async fn write(&mut self, piece: &mut Vec<u8>) -> std::result::Result<(), Gone> {
        self.body.append(piece);
        Ok(())
    }
}

struct Ask(&'static str);

impl Heading for Ask {
    fn write(&self, _: &mut Vec<u8>, _: &Backend) {}

    fn fields(&self, _: &Backend) -> (String, Fields) {
        let mut fields = Fields::new();
        fields.push("TE", &[b"trailers"]);
        (self.0.to_owned(), fields)
    }
}

/// Sends `body` to `path`.
async fn ask(
    forwarder: &Forwarder,
    pool: &Pool,
    path: &'static str,
    body: &[u8],
) -> (Got, std::result::Result<Option<HeaderList>, Trouble>) {
    let (reader, _answer, client) = exchange();
    let mut reader = Incoming::new(reader, 1 << 20, std::time::Duration::from_secs(5));
    client.deliver(|to| to.extend_from_slice(body));
    client.end();
    let passing = Passing {
        method: if body.is_empty() { "GET" } else { "POST" },
        body: if body.is_empty() { Body::None } else { Body::Chunked },
        is_upgrade: false,
        head: &Ask(path),
        bounds: Bounds { answering: Duration::from_millis(500), streams: Streams::Events },
        identity: None,
        client: None,
        listener: None,
    };
    let mut got = Got::default();
    let done = forwarder.pass(pool, &passing, &mut reader, &mut got).await;
    (got, done)
}

/// The pool of a service with these settings.
fn pool(settings: Settings, files: impl FnOnce(&scratch::Dir) -> Result<()>) -> Result<std::sync::Arc<Pool>> {
    let dir = scratch::Dir::new()?;
    files(&dir)?;
    let control = started(&dir)?;
    control.save_object(settings, true)?;
    control.save_object(route("r", "s", &[]), true)?;
    let plan = control.plan();
    plan.pools().next().cloned().ok_or_else(|| Error::internal_msg("there is no pool"))
}

fn status(done: &std::result::Result<Option<HeaderList>, Trouble>) -> Option<&str> {
    done.as_ref().ok()?.as_ref()?.get("grpc-status")
}

fn quiet() -> Logger {
    Logger::default()
}

#[test]
fn a_call_goes_both_ways_and_says_how_it_went() -> Result<()> {
    kinetio::block_on(async {
        let (addr, served) = origin(&Rc::default(), None)?;
        let pool = pool(service("s", &format!("h2c://{addr}")), |_| Ok(()))?;
        let forwarder = Forwarder::new(LIMITS, quiet(), None, None);
        // More than fits in the windows at once.
        let large = vec![7; 300_000];
        let (one, two) =
            kinetio::future::join(ask(&forwarder, &pool, "/echo", &large), ask(&forwarder, &pool, "/echo", b"x")).await;
        assert_eq!((one.0.status, one.0.body == large, status(&one.1)), (200, true, Some("0")));
        assert_eq!(
            (two.0.body.as_slice(), status(&two.1), two.0.headers.get("x-te")),
            (b"x".as_slice(), Some("0"), Some("trailers"))
        );
        let port = two.0.headers.get("x-port").map(str::to_owned);
        let (three, _) = ask(&forwarder, &pool, "/echo", b"y").await;
        let ports = [&one.0, &two.0].map(|got| got.headers.get("x-port"));
        assert!(port.is_some() && ports.contains(&three.headers.get("x-port")), "the connection is used again");
        // How it went is in the head, as there is no body: a client that
        // gets a body looks for it behind that.
        let (got, done) = ask(&forwarder, &pool, "/refused", b"z").await;
        assert_eq!((got.status, got.headers.get("grpc-status"), status(&done)), (200, None, Some("5")));
        let (got, done) = ask(&forwarder, &pool, "/short", b"").await;
        assert!(matches!(done, Err(Trouble::Lost(_))), "{} {done:?}", got.body.len());
        assert!(matches!(ask(&forwarder, &pool, "/silent", b"").await.1, Err(Trouble::Silent)));
        served.abort();
        Ok(())
    })
}

/// What a backend hears until a head or a greeting is over.
async fn hear(listener: TcpListener) -> Result<Vec<u8>> {
    let (stream, _) = listener.accept().await?;
    let mut all = Vec::new();
    while !all.ends_with(b"\r\n\r\n") && !all.ends_with(b"hello\n") {
        let (read, piece) = stream.read(Vec::with_capacity(1024)).await;
        if read? == 0 {
            break;
        }
        all.extend_from_slice(&piece);
    }
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
    Ok(all)
}

#[test]
fn the_gateways_own_question_is_nobodys_and_a_relay_names_its_client() -> Result<()> {
    kinetio::block_on(async {
        for (version, is_service, line) in [
            (None, false, "GET / HTTP/1.1\r\n"),
            (Some(ProxyProtocolVersion::V1), false, "PROXY UNKNOWN\r\nGET / "),
            (None, true, "PROXY UNKNOWN\r\nGET / "),
            (Some(ProxyProtocolVersion::V2), true, "\r\n\r\n\0\r\nQUIT\n\x20\0\0\0GET / "),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let mut settings = service("s", &format!("http://{}", listener.local_addr()?));
            settings.l4_proxy_protocol = is_service;
            settings.health_check_path = "/".into();
            for target in &mut settings.weighted_targets {
                target.proxy_protocol_enabled = version.is_some();
                target.proxy_protocol_version = version.unwrap_or_default();
            }
            let pool = pool(settings, |_| Ok(()))?;
            let backend = pool.backends.first().ok_or_else(|| Error::internal_msg("no backend"))?;
            let health = Health::new(LIMITS, quiet());
            let (heard, tried) = kinetio::future::join(hear(listener), health.attempt(&pool, backend)).await;
            tried?;
            assert!(heard?.starts_with(line.as_bytes()), "{version:?} {is_service}");
        }
        let (listener, door) = (TcpListener::bind("127.0.0.1:0")?, TcpListener::bind("127.0.0.1:0")?);
        let mut settings = service("s", &format!("tcp://{}", listener.local_addr()?));
        (settings.backend_type, settings.l4_proxy_protocol) = ("tcp".into(), true);
        for target in &mut settings.weighted_targets {
            (target.proxy_protocol_enabled, target.proxy_protocol_version) = (true, ProxyProtocolVersion::V2);
        }
        let pool = pool(settings, |_| Ok(()))?;
        let client = TcpStream::connect(door.local_addr()?).await?;
        let (here, _) = door.accept().await?;
        client.write_all(b"hello\n".to_vec()).await.0?;
        let upstream = Upstream::new(LIMITS, quiet());
        let wait = Some(Duration::from_secs(5));
        let (heard, _) = kinetio::future::join(hear(listener), relay(&upstream, &pool, &here, wait)).await;
        let ends = (client.local_addr()?, door.local_addr()?);
        assert_eq!(heard?, [Version::Two.header(Some(ends)), b"hello\n".to_vec()].concat());
        Ok(())
    })
}

#[test]
fn a_connection_that_was_closed_is_replaced() -> Result<()> {
    kinetio::block_on(async {
        let listener = TcpListener::bind_reuseport("127.0.0.1:0")?;
        let (addr, stop) = (listener.local_addr()?, Shutdown::new());
        let server = CoreServer::new(Origin(Rc::default()), Config::default()).with_shutdown(stop.clone());
        let served = kinetio::spawn(async move { server.listen(listener).serve().await });
        let pool = pool(service("s", &format!("h2c://{addr}")), |_| Ok(()))?;
        let forwarder = Forwarder::new(LIMITS, quiet(), None, None);
        assert_eq!(ask(&forwarder, &pool, "/echo", b"x").await.0.status, 200);
        stop.shutdown();
        let _ = served.await;
        // A server that stops answers what it is asked meanwhile, and then
        // closes the connection.
        let _ = ask(&forwarder, &pool, "/echo", b"x").await;
        kinetio::time::sleep(Duration::from_millis(50)).await;
        let done = ask(&forwarder, &pool, "/echo", b"x").await.1;
        assert!(matches!(done, Err(Trouble::Unreached | Trouble::Lost(_))), "{done:?}");
        let listener = TcpListener::bind_reuseport(addr)?;
        let _served = kinetio::spawn(async move {
            let _ = CoreServer::new(Origin(Rc::default()), Config::default()).listen(listener).serve().await;
        });
        assert_eq!(ask(&forwarder, &pool, "/echo", b"x").await.0.status, 200);
        Ok(())
    })
}

#[test]
fn over_tls_the_backend_has_to_be_the_one_that_was_meant() -> Result<()> {
    kinetio::block_on(async {
        let key = KeyPair::generate().map_err(Error::internal)?;
        let params = CertificateParams::new(vec!["cart.example".to_owned()]).map_err(Error::internal)?;
        let pem = params.self_signed(&key).map_err(Error::internal)?.pem();
        let config = ServerConfig::from_pem(&pem, &key.serialize_pem()).map_err(Error::internal)?;
        let (addr, _served) = origin(&Rc::default(), Some(config.alpn(&[b"h2"]).map_err(Error::internal)?))?;
        for (name, is_right) in [("cart.example", true), ("other.example", false)] {
            let (ca_file, server_name) = ("ca.pem".into(), name.into());
            let tls = TlsClientConfig { enabled: true, ca_file, server_name, ..TlsClientConfig::default() };
            let settings = Settings { tls_client_config: Some(tls), ..service("s", &format!("h2://{addr}")) };
            let pool = pool(settings, |dir| Ok(fs::write(dir.path().join("ca.pem"), &pem)?))?;
            let (got, done) = ask(&Forwarder::new(LIMITS, quiet(), None, None), &pool, "/echo", b"x").await;
            assert_eq!((got.body == b"x", done.is_ok()), (is_right, is_right), "{name}: {done:?}");
        }
        Ok(())
    })
}

#[test]
fn a_grpc_server_is_asked_how_it_is() -> Result<()> {
    kinetio::block_on(async {
        let health = Rc::new(Cell::new(1));
        let (addr, _served) = origin(&health, None)?;
        let checks = Health::new(LIMITS, quiet());
        let usual = pool(service("s", &format!("h2c://{addr}")), |_| Ok(()))?;
        let asked = |path: &str| Settings {
            health_check_type: HealthCheckType::Grpc,
            health_check_path: path.into(),
            ..service("s", &format!("h2c://{addr}"))
        };
        let (known, named) = (pool(asked(""), |_| Ok(()))?, pool(asked("cart"), |_| Ok(()))?);
        // Serving, not serving, and without a health service: only who said
        // that there is one takes that for a failure.
        for (status, is_well) in [(1, [true; 3]), (2, [false; 3]), (0, [true, false, false])] {
            health.set(status);
            let mut seen = Vec::new();
            for pool in [&usual, &known, &named] {
                let backend = pool.backends.first().ok_or_else(|| Error::internal_msg("no backend"))?;
                seen.push(checks.attempt(pool, backend).await.is_ok());
            }
            assert_eq!(seen, is_well, "{status}");
        }
        Ok(())
    })
}
