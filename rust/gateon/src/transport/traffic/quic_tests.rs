// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! HTTP/3: who is told of it, and that it is as strict as the rest.

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::rc::Rc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use beerus::{Ctx, Error, Logger, Result, Server};
use gateon_proto::v1::entry_point::Protocol;
use gateon_proto::v1::{self, EntryPoint};
use kinetio::time::sleep;

use super::quic_client::Quic;
use super::tests::{Around, NoGate, Set};
use super::tls_tests::{ANY, Client, Safe, YEARS, host, is_ok, say, terms, with_tls};
use crate::domain::fail::invalid;
use crate::listening::{Limit, Listening};
use crate::usecase::Door;
use crate::usecase::certificate_tests::made;
use crate::usecase::object_tests::entrypoint;

/// A port where nobody is, neither over TCP nor over UDP.
///
/// It is below those the system picks from when it is asked for any port, which
/// every other test does: one of those could be theirs by the time it is used.
fn free() -> Result<SocketAddr> {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = 20_000 + u16::try_from(std::process::id() % 10_000).map_err(Error::internal)?;
    for _ in 0..1_000 {
        let port = first + NEXT.fetch_add(1, Ordering::Relaxed);
        let everywhere = SocketAddr::from(([0, 0, 0, 0], port));
        if TcpListener::bind(everywhere).is_ok() && UdpSocket::bind(everywhere).is_ok() {
            return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
        }
    }
    Err(invalid("no port is free"))
}

/// Saves an entrypoint at `at`, and answers it as a place to listen at.
fn door(around: &Around, at: SocketAddr, protocols: &[Protocol]) -> Result<Door> {
    let tls = Some(v1::TlsConfig { enabled: true, ..v1::TlsConfig::default() });
    let protocols = protocols.to_vec();
    around.control.save_object(EntryPoint { tls, protocols, ..entrypoint("quic", &at.to_string()) }, true)?;
    around.control.doors().into_iter().find(|door| door.id == "quic").ok_or_else(|| invalid("there is no door"))
}

/// Listens at `door` as two cores do, while `test` lasts, and ends in order.
async fn listening(around: &Around, door: &Door, is_up: impl Fn() -> bool, test: impl AsyncFnOnce() -> Result<()>) -> Result<()> {
    let (limit, gate) = (Limit::new(100, 100), Rc::new(NoGate));
    let core = || Rc::new(Listening::at(door.clone(), limit.clone(), &around.traffic, &gate, &Logger::discard()));
    let cores = [core(), core()];
    let served = cores.clone().map(|core| kinetio::spawn(async move { core.serve(Ctx::background()).await }));
    for _ in 0..200 {
        if is_up() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    let done = test().await;
    for core in &cores {
        core.shutdown(Ctx::background()).await?;
    }
    for core in served {
        core.await.map_err(|_| invalid("a core fell over"))??;
    }
    done
}

fn is_told(head: &str, at: SocketAddr) -> bool {
    head.contains(&format!("\r\nalt-svc: h3=\":{}\"; ma=2592000", at.port()))
}

/// The gateway at another address.
fn elsewhere(safe: &Safe, at: SocketAddr) -> Result<Safe> {
    let by = rcgen::Issuer::from_ca_cert_pem(&safe.root, rcgen::KeyPair::generate().map_err(Error::internal)?);
    Ok(Safe { at, by: by.map_err(Error::internal)?, root: safe.root.clone() })
}

#[test]
fn a_browser_is_told_of_http3_and_finds_the_same_gateway_there() -> Result<()> {
    let clear: Set<'_> = ("clear", "headers", &[("set_response_Alt-Svc", "clear")]);
    with_tls("", &[clear], async |safe, around| {
        around.control.save_object(terms("known", "RequireAndVerifyClientCert", &["root"]), true)?;
        around.control.save_object(host("open", "", &[]), true)?;
        around.control.save_object(host("known", "known", &[]), true)?;
        let at = free()?;
        let door = door(&around, at, &[Protocol::TcpProto, Protocol::UdpProto])?;
        let quic = door.quic.clone().ok_or_else(|| invalid("there is no HTTP/3"))?;
        let is_up = || quic.is_open() && around.control.is_listening("quic");
        listening(&around, &door, is_up, async || {
            let there = elsewhere(safe, at)?;
            let head = there.get(ANY, "").await?;
            assert!(is_ok(&head) && is_told(&head, at), "{head}");
            let mut line = there.connect(ANY).await?;
            let head = say(&mut line, "known.example", "").await?;
            assert!(head.starts_with("http/1.1 421") && is_told(&head, at), "who is turned away is told too: {head}");
            let head = there.get(Client { host: "new.example", ..ANY }, "").await?;
            assert!(is_ok(&head) && head.contains("\r\nalt-svc: clear"), "the operator decides: {head}");

            let mut open = Quic::connect(at, safe.terms_of(ANY)?, "open.example").await?;
            let head = open.get("open.example").await?;
            assert!(head.starts_with(":status: 200") && !head.contains("alt-svc"), "{head}");
            // The connection was made for another host, and showed nothing.
            assert!(open.get("known.example").await?.starts_with(":status: 421"));
            let known = Client { host: "known.example", ..ANY };
            let stranger = Quic::connect(at, safe.terms_of(known)?, known.host).await;
            let answer = match stranger {
                Ok(mut stranger) => stranger.get(known.host).await,
                Err(e) => Err(e),
            };
            assert!(answer.is_err(), "{answer:?}");
            let ann = made("ann", YEARS, Some(&safe.by))?;
            let mut ann = Quic::connect(at, safe.terms_of(Client { shows: Some(&ann), ..known })?, known.host).await?;
            assert!(ann.get(known.host).await?.starts_with(":status: 200"));
            Ok(())
        })
        .await?;
        assert!(!quic.is_open() && !around.control.is_listening("quic"));
        Ok(())
    })
}

#[test]
fn an_entrypoint_may_be_there_for_http3_alone() -> Result<()> {
    with_tls("", &[], async |safe, around| {
        around.control.save_object(host("open", "", &[]), true)?;
        let at = free()?;
        let door = door(&around, at, &[Protocol::UdpProto])?;
        listening(
            &around,
            &door,
            || around.control.is_listening("quic"),
            async || {
                assert!(elsewhere(safe, at)?.get(ANY, "").await.is_err());
                let mut open = Quic::connect(at, safe.terms_of(ANY)?, "open.example").await?;
                assert!(open.get("open.example").await?.starts_with(":status: 200"));
                Ok(())
            },
        )
        .await
    })
}

#[test]
fn a_port_alone_is_every_address_that_this_machine_has() -> Result<()> {
    with_tls("", &[], async |_, around| {
        let port = free()?.port();
        around.control.save_object(entrypoint("all", &format!(":{port}")), true)?;
        let door = around.control.doors().into_iter().find(|door| door.id == "all").ok_or_else(|| invalid("no door"))?;
        let at = door.socket()?;
        assert!(at.port() == port && at.ip().is_unspecified());
        listening(
            &around,
            &door,
            || around.control.is_listening("all"),
            async || {
                let (head, _) = super::tests::ask(SocketAddr::from(([127, 0, 0, 1], port)), "GET /r/a", "").await?;
                assert!(is_ok(&head), "{head}");
                Ok(())
            },
        )
        .await
    })
}

#[test]
fn nobody_is_sent_to_http3_that_is_not_there() -> Result<()> {
    with_tls("", &[], async |safe, around| {
        around.control.save_object(host("open", "", &[]), true)?;
        let at = free()?;
        let door = door(&around, at, &[Protocol::TcpProto, Protocol::UdpProto])?;
        let _taken = UdpSocket::bind(at)?;
        listening(
            &around,
            &door,
            || around.control.is_listening("quic"),
            async || {
                let head = elsewhere(safe, at)?.get(ANY, "").await?;
                assert!(is_ok(&head) && !head.contains("alt-svc"), "{head}");
                Ok(())
            },
        )
        .await?;
        // Without TLS there is no HTTP/3, and the rest is as it would be.
        let at = free()?;
        let door = Door { is_tls: false, address: at.to_string(), ..door };
        listening(
            &around,
            &door,
            || around.control.is_listening("quic"),
            async || {
                let (head, _) = super::tests::ask(at, "GET /r/a", "").await?;
                assert!(is_ok(&head) && !head.contains("alt-svc"), "{head}");
                Ok(())
            },
        )
        .await
    })
}
