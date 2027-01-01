// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where the gateway may be sent to look, and what it makes of it.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use beerus::{Code, Error, Result};
use gateon_proto::v1::TlsClientConfig;
use kinetio_http::grpc::{Reflection, Routes};
use kinetio_http::tls::ServerConfig;
use rcgen::{CertificateParams, KeyPair};

use super::Control;
use super::first_run_tests::env;
use crate::config::Management;
use crate::scratch;

fn with(loopback: bool, port: u16, check: impl FnOnce(&scratch::Dir, &Arc<Control>) -> Result<()>) -> Result<()> {
    let dir = scratch::Dir::new()?;
    let mut env = env(dir.path())?;
    (env.loopback_probes, env.management.port) = (loopback, Some(port));
    let control = Control::open(env)?;
    assert_eq!(Management::of(control.env(), None)?.addr.port(), port);
    check(&dir, &control)
}

/// What a server was asked, and what it says to the next who asks.
pub(super) type Talk = Arc<Mutex<(Vec<String>, Vec<String>)>>;

/// A server that gives these answers, one a connection.
pub(super) fn server(answers: &[String]) -> Result<(SocketAddr, Talk)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let talk = Talk::new(Mutex::new((Vec::new(), answers.iter().rev().cloned().collect())));
    let heard = talk.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut asked = vec![0; 4096];
            let Ok(length) = stream.read(&mut asked) else { return };
            asked.truncate(length);
            let mut talk = heard.lock().unwrap_or_else(PoisonError::into_inner);
            talk.0.push(String::from_utf8_lossy(&asked).into_owned());
            let Some(answer) = talk.1.pop() else { return };
            drop(talk);
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    Ok((addr, talk))
}

pub(super) fn asked(talk: &Talk) -> Vec<String> {
    talk.lock().unwrap_or_else(PoisonError::into_inner).0.clone()
}

pub(super) fn page(headers: &str, body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n{headers}\r\n{body}", body.len())
}

fn says<T: std::fmt::Debug>(done: Result<T>, code: Code, words: &str) {
    assert!(done.as_ref().is_err_and(|e| e.code == code && e.message.contains(words)), "{done:?} is not {words:?}");
}

#[test]
fn the_gateway_is_not_sent_where_the_asker_could_not_go() -> Result<()> {
    with(false, 9, |_, control| {
        let (addr, talk) = server(&[])?;
        let port = addr.port();
        kinetio::block_on(async {
            for host in
                ["127.0.0.1", "localhost", "[::ffff:127.0.0.1]", "10.0.0.1", "[64:ff9b::a00:1]", "169.254.169.254", "0.0.0.0"]
            {
                let url = format!("http://{host}:{port}/");
                says(control.test_target(&url, "GET").await, Code::INVALID, "not an address on the Internet");
            }
            for (host, why) in [("localhost", "is this host"), ("169.254.169.254", "metadata"), ("[::]", "no address")] {
                says(control.discover_tech(&format!("http://{host}:{port}"), None).await, Code::INVALID, why);
                says(control.discover_grpc(&format!("{host}:{port}"), None).await, Code::INVALID, "");
            }
            for (url, method) in
                [("", ""), ("ftp://a.example", "GET"), ("http://a.example", "TRACE"), ("http://a.example", "CONNECT")]
            {
                says(control.test_target(url, method).await, Code::INVALID, "");
            }
            says(control.discover_tech("  ", None).await, Code::INVALID, "url is required");
        });
        assert!(asked(&talk).is_empty());
        Ok(())
    })
}

#[test]
fn its_own_management_listener_is_no_service() -> Result<()> {
    let (addr, talk) = server(&[])?;
    with(true, addr.port(), |_, control| {
        kinetio::block_on(async {
            let words = "own management listener";
            says(control.discover_tech(&format!("localhost:{}", addr.port()), None).await, Code::INVALID, words);
            says(control.discover_grpc(&addr.to_string(), None).await, Code::INVALID, words);
        });
        assert!(asked(&talk).is_empty());
        Ok(())
    })
}

#[test]
fn a_service_is_told_by_what_it_answers() -> Result<()> {
    with(true, 9, |_, control| {
        let chunked = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\n<pgA\r\n5\r\ndmin>\r\n0\r\n\r\n";
        let to_close = "HTTP/1.0 200 OK\r\nserver: old\r\n\r\nSYNO.SDS.Session";
        for (answers, tech, advice) in [
            (vec![chunked.to_owned()], "pgadmin4", 2),
            (vec![to_close.to_owned()], "synology_dsm", 2),
            (vec![page("set-cookie: id=1\r\n", "x"), page("", "SYNO.API")], "synology_dsm", 2),
            // It answers every path with its one page.
            (vec![page("set-cookie: id=1\r\n", "x"), page("", "x")], "generic_http", 0),
            (vec![page("content-type: application/grpc\r\n", "")], "grpc", 1),
            (vec![page("x-powered-by: Go 1.27\r\n", "")], "golang", 1),
            (vec![page("x-powered-by: GoAhead\r\n", "")], "generic_http", 0),
            (vec!["HTTP/1.1 302 Found\r\nlocation: /in\r\ncontent-length: 0\r\n\r\n".into(), page("", "pgAdmin")], "pgadmin4", 2),
            // Another host is not what was asked about.
            (vec!["HTTP/1.1 302 Found\r\nlocation: http://localhost/\r\ncontent-length: 0\r\n\r\n".into()], "generic_http", 0),
        ] {
            let (addr, talk) = server(&answers)?;
            let found = kinetio::block_on(control.discover_tech(&addr.to_string(), None))?;
            assert_eq!((found.tech.as_str(), found.recommendations.len()), (tech, advice), "{answers:?}");
            assert_eq!(asked(&talk).len(), answers.len(), "{answers:?}");
            assert!(found.detected_info.contains_key("status"));
        }
        Ok(())
    })
}

#[test]
fn a_server_that_breaks_off_or_goes_round_is_an_error() -> Result<()> {
    with(true, 9, |_, control| {
        let round = "HTTP/1.1 301 Moved\r\nlocation: /\r\ncontent-length: 0\r\n\r\n".to_owned();
        let found = server(&vec![round; 9])?;
        let answer = kinetio::block_on(control.discover_tech(&found.0.to_string(), None))?;
        assert_eq!(answer.detected_info.get("status").map(String::as_str), Some("301"));
        assert_eq!(asked(&found.1).len(), 4);
        for answer in ["", "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nx", "SSH-2.0-x\r\n\r\n", "HTTP/1.1 200 OK\r\n"] {
            let (addr, _) = server(&[answer.into()])?;
            says(kinetio::block_on(control.discover_tech(&addr.to_string(), None)), Code::UNAVAILABLE, "");
        }
        Ok(())
    })
}

/// A gRPC server with one service, and reflection as before 2023 or as now.
async fn grpc(is_old: bool, tls: Option<ServerConfig>) -> Result<(SocketAddr, kinetio::JoinHandle<()>)> {
    let reflection = Reflection::new(&[&DESCRIPTORS]).map_err(|e| Error::internal_msg(format!("{e:?}")))?;
    let listener = kinetio::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let old = reflection.v1alpha();
    let config = kinetio_http::Config::default();
    let served = kinetio::spawn(async move {
        let routes = Routes::new();
        let _ = match (is_old, tls) {
            (true, _) => kinetio_http::serve_on(listener, routes.add_service(old), config, None).await,
            (false, None) => kinetio_http::serve_on(listener, routes.add_service(reflection), config, None).await,
            (false, Some(tls)) => {
                kinetio_http::serve_tls_on(listener, routes.add_service(reflection), config, Arc::new(tls), None).await
            }
        };
    });
    Ok((addr, served))
}

/// A `FileDescriptorSet` of `a.proto`, package `shop`, service `Cart`.
const DESCRIPTORS: [u8; 25] = *b"\x0a\x17\x0a\x07a.proto\x12\x04shop\x32\x06\x0a\x04Cart";

#[test]
fn a_grpc_server_tells_its_services() -> Result<()> {
    with(true, 9, |dir, control| {
        kinetio::block_on(async {
            for is_old in [false, true] {
                let (addr, served) = grpc(is_old, None).await?;
                let found = control.discover_grpc(&addr.to_string(), None).await?;
                assert_eq!(found, ["shop.Cart"], "{is_old}");
                served.abort();
            }
            let key = KeyPair::generate().map_err(Error::internal)?;
            let params = CertificateParams::new(vec!["cart.example".to_owned()]).map_err(Error::internal)?;
            let pem = params.self_signed(&key).map_err(Error::internal)?.pem();
            fs::write(dir.path().join("ca.pem"), &pem)?;
            let config = ServerConfig::from_pem(&pem, &key.serialize_pem()).map_err(Error::internal)?;
            let config = config.alpn(&[b"h2"]).map_err(Error::internal)?;
            let (addr, _served) = grpc(false, Some(config)).await?;
            let url = format!("h2://{addr}");
            let tls = |ca: &str, name: &str, skip_verify| {
                let (ca_file, server_name) = (ca.into(), name.into());
                Some(TlsClientConfig { enabled: true, ca_file, server_name, skip_verify, ..TlsClientConfig::default() })
            };
            for good in [tls("ca.pem", "cart.example", false), tls("", "", true)] {
                assert_eq!(control.discover_grpc(&url, good).await?, ["shop.Cart"]);
            }
            for bad in [None, tls("", "cart.example", false), tls("ca.pem", "", false), tls("ca.pem", "other.example", false)] {
                says(control.discover_grpc(&url, bad).await, Code::UNAVAILABLE, "TLS");
            }
            says(control.discover_grpc(&url, tls("none.pem", "", false)).await, Code::INVALID, "no such file");
            let (addr, _) = server(&[page("", "x")])?;
            says(control.discover_grpc(&addr.to_string(), None).await, Code::UNAVAILABLE, "");
            Ok(())
        })
    })
}
