// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! That what is done here is known elsewhere.

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::v1;
use kinetio::net::{TcpListener, TcpStream};
use kinetio::time::{sleep, timeout};
use kinetio_http::json::{Value, from_slice};
use kinetio_http::tls::ServerConfig;
use kinetio_http_tls::Connection;
use rcgen::{CertificateParams, KeyPair};

use super::control::Control;
use super::copies::{CopyNumbers, Link};
use super::object_tests::started_in;
use super::settings_tests::note;
use super::trail::Note;
use crate::domain::syslog::Receiver;
use crate::scratch;

const HEAD: &str = "gw-1 gateon - audit - ";

fn copied(dir: &scratch::Dir, to: &str, authority: Option<&str>) -> Result<Arc<Control>> {
    let to = Receiver::parse(to)?;
    started_in(dir, |env| {
        (env.copies.to, env.copies.authority) = (Some(to), authority.map(str::to_owned));
        env.traces.node = Some("gw-1".to_owned());
    })
}

fn did(control: &Control, details: &str) {
    control.note(Note { details: details.into(), ..note() });
}

fn refused(control: &Control, details: &str) {
    control.note_refusal(Note { action: "login_failed", details: details.into(), ..note() });
}

/// What the entries in `heard` say was done. Each is as long as it says.
fn details(mut heard: &str) -> Result<Vec<String>> {
    let whole = heard;
    let bad = || Error::internal_msg(format!("no message: {whole:?}"));
    let mut all = Vec::new();
    while !heard.is_empty() {
        let (length, rest) = heard.split_once(' ').ok_or_else(bad)?;
        let (message, rest) = rest.split_at_checked(length.parse().map_err(Error::internal)?).ok_or_else(bad)?;
        let (head, entry) = message.split_once(HEAD).ok_or_else(bad)?;
        assert!(head.starts_with("<109>1 20") && head.ends_with("Z "), "{head}");
        let entry: Value = from_slice(entry.as_bytes()).map_err(Error::internal)?;
        let of = |name: &str| entry.get(name).and_then(Value::as_str).unwrap_or_default().to_owned();
        assert!(of("userId") == "ann" && head.contains(&of("timestamp")) && !of("id").is_empty());
        all.push(of("details"));
        heard = rest;
    }
    Ok(all)
}

async fn called(listener: &TcpListener) -> Result<TcpStream> {
    let called = timeout(Duration::from_secs(5), listener.accept()).await;
    Ok(called.map_err(|_| Error::internal_msg("nobody calls"))??.0)
}

async fn hear(tcp: &TcpStream) -> Result<String> {
    let (read, mut heard) = tcp.read(Vec::with_capacity(1 << 20)).await;
    heard.truncate(read?);
    String::from_utf8(heard).map_err(Error::internal)
}

fn numbers(control: &Control) -> Result<CopyNumbers> {
    control.copy_numbers().ok_or_else(|| Error::internal_msg("there are no copies"))
}

#[test]
fn what_was_done_is_told_before_who_was_refused() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let (control, mut link) = (copied(&dir, &format!("tcp://{}", listener.local_addr()?), None)?, Link::default());
        refused(&control, "no");
        did(&control, "one\nmore \u{e9}");
        control.send_copies(&mut link).await;
        let tcp = called(&listener).await?;
        assert_eq!(details(&hear(&tcp).await?)?, ["one\nmore \u{e9}", "no"]);
        assert_eq!(numbers(&control)?, CopyNumbers { sent: 2, left_out: (0, 0), is_connected: true });
        // It hangs up, which is known before there is anything to tell.
        drop(tcp);
        for _ in 0..200 {
            control.send_copies(&mut link).await;
            if !numbers(&control)?.is_connected {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        assert!(!numbers(&control)?.is_connected);
        did(&control, "two");
        // And it is called again, though not at once.
        control.send_copies(&mut link).await;
        assert_eq!(numbers(&control)?.sent, 2);
        control.send_last_copies_of_test(&mut link).await?;
        let tcp = called(&listener).await?;
        assert_eq!(details(&hear(&tcp).await?)?, ["two"]);
        Ok(())
    })
}

impl Control {
    /// Sends until everything is sent.
    async fn send_last_copies_of_test(&self, link: &mut Link) -> Result<()> {
        let before = numbers(self)?.sent;
        for _ in 0..1_000 {
            self.send_copies(link).await;
            if numbers(self)?.sent > before {
                return Ok(());
            }
            sleep(Duration::from_millis(5)).await;
        }
        Err(Error::internal_msg("nothing was sent"))
    }
}

#[test]
fn an_entry_of_the_trail_goes_with_its_signature() -> Result<()> {
    kinetio::block_on(async {
        let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
        let control = copied(&dir, &format!("tcp://{}", listener.local_addr()?), None)?;
        let mut config = (*control.config()).clone();
        config.audit =
            Some(v1::AuditConfig { enabled: true, sign_entries: true, signature_key: "k".repeat(32), ..<_>::default() });
        control.note_under(&config, Note { details: "signed".into(), ..note() });
        control.send_copies(&mut Link::default()).await;
        let tcp = called(&listener).await?;
        let heard = hear(&tcp).await?;
        let (_, signature) = heard.split_once(r#""signature":""#).ok_or_else(|| Error::internal_msg("no signature"))?;
        let signature = signature.split_once('"').map_or("", |(signature, _)| signature);
        assert!(signature.len() == 64 && details(&heard)? == ["signed"], "{heard}");
        assert!(control.trail().since(0).0.len() == 1, "who watches the trail sees it too");
        Ok(())
    })
}

#[test]
fn refused_sign_ins_cannot_push_out_what_was_done() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = copied(&dir, "tcp://127.0.0.1:1", None)?;
    (0..1_030).for_each(|at| did(&control, &at.to_string()));
    refused(&control, "no");
    assert_eq!(numbers(&control)?, CopyNumbers { sent: 0, left_out: (6, 0), is_connected: false });
    kinetio::block_on(async {
        control.send_copies(&mut Link::default()).await;
        assert_eq!(numbers(&control)?.left_out, (6, 0));
        Ok(())
    })
}

#[test]
fn the_last_entries_leave_before_the_gateway_ends() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let control = copied(&dir, &format!("udp://{}", socket.local_addr()?), None)?;
    control.send_last_copies();
    did(&control, "left");
    control.send_last_copies();
    let mut heard = [0; 2_048];
    let length = socket.recv(&mut heard)?;
    let heard = String::from_utf8_lossy(heard.get(..length).unwrap_or_default()).into_owned();
    assert!(heard.starts_with("<109>1 20") && heard.contains(HEAD) && heard.contains(r#""details":"left""#), "{heard}");
    Ok(())
}

/// Takes one connection and two entries that come on it over TLS.
async fn hear_secret(listener: &TcpListener, config: &ServerConfig) -> Result<String> {
    let tcp = called(&listener).await?;
    let mut tls = Connection::server(config).map_err(Error::internal)?;
    let mut heard = String::new();
    loop {
        let out = std::mem::take(tls.outgoing());
        if !out.is_empty() {
            tcp.write_all(out).await.0?;
        }
        heard += &String::from_utf8(std::mem::take(tls.plaintext())).map_err(Error::internal)?;
        if heard.matches(HEAD).count() == 2 {
            return Ok(heard);
        }
        let (read, mut came) = tcp.read(Vec::with_capacity(16_384)).await;
        came.truncate(read?);
        if came.is_empty() {
            return Err(Error::internal_msg("it hung up"));
        }
        tls.read_tls(&came).map_err(Error::internal)?;
    }
}

#[test]
fn over_tls_only_the_receiver_that_was_meant_hears() -> Result<()> {
    kinetio::block_on(async {
        for (name, is_right) in [("localhost", true), ("other.example", false)] {
            let (dir, listener) = (scratch::Dir::new()?, TcpListener::bind("127.0.0.1:0")?);
            let key = KeyPair::generate().map_err(Error::internal)?;
            let params = CertificateParams::new(vec![name.to_owned()]).map_err(Error::internal)?;
            let pem = params.self_signed(&key).map_err(Error::internal)?.pem();
            let config = ServerConfig::from_pem(&pem, &key.serialize_pem()).map_err(Error::internal)?;
            let authority = dir.path().join("logs.pem");
            fs::write(&authority, &pem)?;
            let to = format!("tls://localhost:{}", listener.local_addr()?.port());
            let control = copied(&dir, &to, authority.to_str())?;
            did(&control, "secret");
            let served = kinetio::spawn(async move { timeout(Duration::from_secs(5), hear_secret(&listener, &config)).await });
            let mut link = Link::default();
            control.send_copies(&mut link).await;
            // TLS says something of its own after it is made, which is not
            // the end.
            sleep(Duration::from_millis(50)).await;
            did(&control, "more");
            control.send_copies(&mut link).await;
            let heard = served.await.map_err(|_| Error::internal_msg("the receiver is gone"))?;
            assert_eq!(
                heard.ok().and_then(Result::ok).is_some_and(|text| details(&text).is_ok_and(|all| all == ["secret", "more"])),
                is_right,
                "{name}"
            );
            assert_eq!(numbers(&control)?.sent, if is_right { 2 } else { 0 });
        }
        Ok(())
    })
}

#[test]
fn a_copy_that_cannot_be_made_keeps_the_gateway_from_starting() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let missing = dir.path().join("none.pem");
    for (to, expected) in
        [("tls://localhost:1", "GATEON_AUDIT_SYSLOG_CA: "), ("tcp://localhost:1", "is for a receiver at tls://")]
    {
        let refusal = copied(&dir, to, missing.to_str()).err().map(|e| e.message).unwrap_or_default();
        assert!(refusal.contains(expected), "{refusal}");
    }
    let alone = started_in(&dir, |env| env.copies.authority = Some("ca.pem".into()));
    assert!(alone.is_err_and(|e| e.message.contains("GATEON_AUDIT_SYSLOG_ADDR is not")));
    assert!(started_in(&dir, |_| ())?.copy_numbers().is_none());
    Ok(())
}
