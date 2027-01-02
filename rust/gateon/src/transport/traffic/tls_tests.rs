// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a client has to show in its handshake, by the host it asks for, and
//! what its requests are known by after.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::v1;
use kinetio::net::TcpListener;
use kinetio_http::tls::ClientConfig;
use kinetio_http::{Config, CoreServer};
use rcgen::{Issuer, KeyPair};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{RootCertStore, SupportedProtocolVersion};

use super::tests::{Around, NoGate, Set, ask, with_env};
use crate::config::Env;
use crate::data::line::Line;
use crate::domain::certificate::fingerprint;
use crate::domain::fail::invalid;
use crate::usecase::certificate_tests::{Made, authority, made};
use crate::usecase::object_tests::{entrypoint, route};
use crate::usecase::{Control, Note};

const KEY: &str = "0123456789abcdef0123456789abcdef";
pub(super) const YEARS: (i32, i32) = (2020, 2100);

/// Who signs, and a gateway that speaks TLS at this address.
pub(super) struct Safe {
    pub(super) at: SocketAddr,
    pub(super) by: Issuer<'static, KeyPair>,
    pub(super) root: String,
}

/// A client, as it does TLS.
#[derive(Clone, Copy)]
pub(super) struct Client<'a> {
    pub(super) host: &'a str,
    pub(super) shows: Option<&'a Made>,
    pub(super) versions: &'static [&'static SupportedProtocolVersion],
    pub(super) protocol: Option<&'static str>,
}

const OLD: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
const NEW: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
pub(super) const ANY: Client<'_> =
    Client { host: "open.example", shows: None, versions: rustls::ALL_VERSIONS, protocol: Some("http/1.1") };

fn note() -> Note {
    let ip = std::net::Ipv4Addr::LOCALHOST.into();
    Note { who: "a".into(), ip, action: "update", resource: "settings", details: String::new() }
}

impl Safe {
    /// Connects as that client.
    pub(super) async fn connect(&self, as_: Client<'_>) -> Result<Line> {
        let config = ClientConfig::from_rustls(self.terms_of(as_)?);
        Line::open("127.0.0.1", self.at.port(), Some((&config, as_.host)), &|_| Ok(())).await
    }

    /// How that client does TLS.
    pub(super) fn terms_of(&self, as_: Client<'_>) -> Result<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(self.root.as_bytes()).map_err(Error::internal)?).map_err(Error::internal)?;
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(default_provider()));
        let builder = builder.with_protocol_versions(as_.versions).map_err(Error::internal)?.with_root_certificates(roots);
        let mut config = match as_.shows {
            Some(Made(certificate, key)) => {
                let certificate = CertificateDer::from_pem_slice(certificate.as_bytes()).map_err(Error::internal)?;
                let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(Error::internal)?;
                builder.with_client_auth_cert(vec![certificate], key).map_err(Error::internal)?
            }
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = as_.protocol.iter().map(|protocol| protocol.as_bytes().to_vec()).collect();
        Ok(config)
    }

    /// Connects and asks for `/r/a` of the host that it is connected for.
    pub(super) async fn get(&self, as_: Client<'_>, headers: &str) -> Result<String> {
        say(&mut self.connect(as_).await?, as_.host, headers).await
    }
}

/// Asks for `/r/a` of a host, and answers the head of what it says.
pub(super) async fn say(line: &mut Line, host: &str, headers: &str) -> Result<String> {
    line.send(format!("GET /r/a HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n").into_bytes()).await?;
    let mut all = Vec::new();
    loop {
        if !line.receive(&mut all).await? {
            return Err(invalid("it was cut off"));
        }
        let text = String::from_utf8_lossy(&all).to_ascii_lowercase();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head.split("\r\ncontent-length: ").nth(1).and_then(|rest| rest.lines().next()?.parse().ok());
            if length.is_some_and(|length: usize| body.len() >= length) {
                return Ok(head.to_owned());
            }
        }
    }
}

fn keep(control: &Control, name: &str, text: &str) -> Result<String> {
    control.store_certificate(name, text.as_bytes()).map(|stored| stored.path)
}

/// Has the gateway present a certificate of `by`, and know that authority.
pub(super) fn furnish(control: &Control, by: &Issuer<'_, KeyPair>, root: &str, auth: &str) -> Result<()> {
    let mut certificates = Vec::new();
    for host in ["open.example", "known.example", "new.example"] {
        let Made(certificate, key) = made(host, YEARS, Some(by))?;
        let cert_file = keep(control, &format!("{host}.crt"), &certificate)?;
        let key_file = keep(control, &format!("{host}.key"), &key)?;
        certificates.push(v1::Certificate { id: host.into(), cert_file, key_file, ..v1::Certificate::default() });
    }
    let ca_file = keep(control, "root.crt", root)?;
    let authority = v1::ClientAuthority { id: "root".into(), name: "root".into(), ca_file };
    let tls = v1::TlsConfig {
        certificates,
        client_authorities: vec![authority],
        client_auth_type: auth.into(),
        ..v1::TlsConfig::default()
    };
    control.save_settings(v1::GlobalConfig { tls: Some(tls), ..v1::GlobalConfig::default() }, true, note())
}

pub(super) fn host(name: &str, option: &str, middlewares: &[&str]) -> v1::Route {
    let tls = Some(v1::RouteTLSConfig { option_id: option.into(), ..v1::RouteTLSConfig::default() });
    v1::Route { rule: format!("Host(`{name}.example`)"), tls, ..route(name, "app", middlewares) }
}

pub(super) fn terms(id: &str, auth: &str, authorities: &[&str]) -> v1::TLSOption {
    let client_authority_ids = authorities.iter().map(|id| (*id).to_owned()).collect();
    v1::TLSOption { id: id.into(), client_auth_type: auth.into(), client_authority_ids, ..v1::TLSOption::default() }
}

/// Runs `test` with a gateway that speaks TLS, and asks a client for a
/// certificate as `auth` says where no options say otherwise.
pub(super) fn with_tls(auth: &str, middlewares: &[Set<'_>], test: impl AsyncFnOnce(&Safe, Around) -> Result<()>) -> Result<()> {
    with_tls_in(|_| (), auth, middlewares, test)
}

/// The same in an environment that is changed so.
fn with_tls_in(
    change: impl FnOnce(&mut Env),
    auth: &str,
    middlewares: &[Set<'_>],
    test: impl AsyncFnOnce(&Safe, Around) -> Result<()>,
) -> Result<()> {
    with_env(
        change,
        |_| Ok(()),
        middlewares,
        async |_, around| {
            let (by, root) = authority("the root")?;
            furnish(&around.control, &by, &root, auth)?;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let at = listener.local_addr()?;
            let tls = Some(v1::TlsConfig { enabled: true, ..v1::TlsConfig::default() });
            around.control.save_object(v1::EntryPoint { tls, ..entrypoint("safe", &at.to_string()) }, true)?;
            let door = around.control.doors().into_iter().find(|door| door.is_tls).ok_or_else(|| invalid("there is no door"))?;
            let gateway = around.traffic.clone().serve(door, NoGate);
            let config = Arc::new(around.control.server_tls()?);
            let served = kinetio::spawn(async move {
                drop(CoreServer::new(gateway, Config::default()).listen_tls(listener, config).serve().await);
            });
            let done = test(&Safe { at, by, root }, around).await;
            served.abort();
            done
        },
    )
}

pub(super) fn is_ok(head: &str) -> bool {
    head.starts_with("http/1.1 200")
}

fn is_misdirected(head: &str) -> bool {
    head.starts_with("http/1.1 421")
}

#[test]
fn a_host_has_its_own_terms_and_no_other_way_leads_to_it() -> Result<()> {
    with_tls("", &[], async |safe, Around { control, .. }| {
        control.save_object(terms("known", "RequireAndVerifyClientCert", &["root"]), true)?;
        control.save_object(host("open", "", &[]), true)?;
        control.save_object(host("known", "known", &[]), true)?;
        let (ann, stranger) = (made("ann", YEARS, Some(&safe.by))?, made("ann", YEARS, None)?);
        let known = Client { host: "known.example", ..ANY };
        assert!(safe.get(known, "").await.is_err() && safe.get(Client { shows: Some(&stranger), ..known }, "").await.is_err());
        let mut line = safe.connect(Client { shows: Some(&ann), ..known }).await?;
        assert!(is_ok(&say(&mut line, "known.example", "").await?) && is_ok(&say(&mut line, "open.example", "").await?));
        // Who shook hands for another host has not been asked.
        let mut other = safe.connect(Client { shows: Some(&ann), ..ANY }).await?;
        assert!(is_ok(&say(&mut other, "open.example", "").await?));
        assert!(is_misdirected(&say(&mut other, "known.example", "").await?));
        assert!(is_ok(&say(&mut other, "open.example", "").await?), "the connection is still good for what it was made for");
        // What was agreed on before does not hold once more is asked.
        let option =
            v1::TLSOption { min_tls_version: "TLS1.3".into(), ..terms("known", "RequireAndVerifyClientCert", &["root"]) };
        control.save_object(option, false)?;
        assert!(is_misdirected(&say(&mut line, "known.example", "").await?));
        assert!(is_ok(&safe.get(Client { shows: Some(&ann), ..known }, "").await?));
        Ok(())
    })
}

#[test]
fn a_proxy_that_ended_tls_was_there_to_ask() -> Result<()> {
    with_tls("", &[], async |_, Around { control, .. }| {
        control.save_object(terms("known", "RequireAndVerifyClientCert", &["root"]), true)?;
        control.save_object(v1::Route { rule: "Host(`a.example`)".into(), ..host("known", "known", &[]) }, true)?;
        let plain = control.doors().into_iter().find(|door| !door.is_tls).ok_or_else(|| invalid("there is no door"))?.socket()?;
        assert!(ask(plain, "GET /r/a", "").await?.0.starts_with("http/1.1 403"));
        assert!(ask(plain, "GET /r/a\nX-Forwarded-Proto: https", "").await?.0.starts_with("http/1.1 200"));
        Ok(())
    })
}

#[test]
fn what_a_set_of_options_says_is_what_is_spoken() -> Result<()> {
    with_tls("", &[], async |safe, Around { control, .. }| {
        control.save_object(host("open", "", &[]), true)?;
        let known = Client { host: "known.example", ..ANY };
        for (option, old, new) in [
            (v1::TLSOption { min_tls_version: "TLS1.3".into(), ..terms("known", "", &[]) }, false, true),
            (v1::TLSOption { max_tls_version: "TLS1.2".into(), ..terms("known", "", &[]) }, true, false),
            (v1::TLSOption { alpn_protocols: vec!["h2".into()], ..terms("known", "", &[]) }, false, false),
            (terms("known", "", &[]), true, true),
        ] {
            control.save_object(option.clone(), true)?;
            control.save_object(host("known", "known", &[]), true)?;
            let old_is = safe.get(Client { versions: OLD, ..known }, "").await.is_ok();
            let new_is = safe.get(Client { versions: NEW, ..known }, "").await.is_ok();
            assert_eq!((old_is, new_is), (old, new), "{option:?}");
            for versions in [OLD, NEW] {
                assert!(is_ok(&safe.get(Client { versions, ..ANY }, "").await?), "nobody else is asked that");
            }
        }
        Ok(())
    })
}

#[test]
fn who_cannot_be_checked_is_not_let_in() -> Result<()> {
    with_tls("", &[], async |safe, Around { control, .. }| {
        let (by, root) = authority("another root")?;
        let mut settings = control.config().as_ref().clone();
        let other =
            v1::ClientAuthority { id: "other".into(), name: "other".into(), ca_file: keep(&control, "other.crt", &root)? };
        settings.tls.get_or_insert_default().client_authorities.push(other);
        control.save_settings(settings, true, note())?;
        control.save_object(terms("known", "VerifyClientCertIfGiven", &["other"]), true)?;
        control.save_object(host("open", "", &[]), true)?;
        control.save_object(host("known", "known", &[]), true)?;
        let (ann, other) = (made("ann", YEARS, Some(&safe.by))?, made("ann", YEARS, Some(&by))?);
        let known = Client { host: "known.example", ..ANY };
        // Not every authority the gateway knows is one of this host's.
        assert!(safe.get(Client { shows: Some(&ann), ..known }, "").await.is_err());
        assert!(is_ok(&safe.get(Client { shows: Some(&other), ..known }, "").await?) && is_ok(&safe.get(known, "").await?));
        std::fs::remove_file(control.env().data_dir.join("certs/other.crt"))?;
        control.save_object(terms("known", "RequireAndVerifyClientCert", &["other"]), true)?;
        assert!(safe.get(Client { shows: Some(&other), ..known }, "").await.is_err() && safe.get(known, "").await.is_err());
        assert!(control.plan().troubles.iter().any(|why| why.contains("nobody is served with the TLS options \"known\"")));
        assert!(is_ok(&safe.get(ANY, "").await?));
        Ok(())
    })
}

#[test]
fn a_route_nobody_could_reach_is_told_of() -> Result<()> {
    with_tls("", &[], async |safe, Around { control, .. }| {
        let strict = v1::TLSOption { sni_strict: true, ..terms("strict", "", &[]) };
        let (one, two) = (terms("one", "", &[]), terms("two", "", &[]));
        [strict, one, two].into_iter().try_for_each(|option| control.save_object(option, true).map(drop))?;
        let rule = |rule: &str, of: v1::Route| v1::Route { rule: rule.into(), ..of };
        control.save_object(rule("PathPrefix(`/n`)", host("nameless", "one", &[])), true)?;
        control.save_object(rule("Host(`*.strict.example`)", host("wide", "strict", &[])), true)?;
        control.save_object(rule("Host(`open.example`) && PathPrefix(`/r`)", host("first", "one", &[])), true)?;
        control.save_object(rule("Host(`open.example`) && PathPrefix(`/s`)", host("second", "two", &[])), true)?;
        // It comes first and asks for nothing, and the others need what
        // they ask for.
        control.save_object(v1::Route { priority: 9, ..rule("Host(`open.example`)", host("free", "", &[])) }, true)?;
        // One route of two names has them both.
        control.save_object(rule("Host(`known.example`) || Host(`new.example`)", host("both", "two", &[])), true)?;
        for host in ["open.example", "known.example", "new.example"] {
            assert!(is_ok(&safe.get(Client { host, ..ANY }, "").await?), "{host}");
        }
        let plan = control.plan();
        let is_told =
            |id: &str| plan.troubles.iter().any(|why| why.contains(&format!("route \"{id}\"")) && why.contains("over TLS"));
        let told: Vec<_> = ["nameless", "wide", "first", "second", "free", "both"].into_iter().filter(|id| is_told(id)).collect();
        assert_eq!(told, ["nameless", "wide", "second"], "{:?}", plan.troubles);
        Ok(())
    })
}

#[test]
fn a_session_is_no_good_without_its_certificate() -> Result<()> {
    let bind: Set<'_> = ("bind", "tls_binding", &[("cookie_name", "sid"), ("secret", KEY)]);
    with_tls("RequestClientCert", &[bind], async |safe, Around { control, origin, .. }| {
        control.save_object(host("open", "", &["bind"]), true)?;
        let (ann, bob) = (made("ann", YEARS, None)?, made("bob", YEARS, None)?);
        let (ann, bob) = (Client { shows: Some(&ann), ..ANY }, Client { shows: Some(&bob), ..ANY });
        *origin.given.borrow_mut() =
            Some((vec![("set-cookie", "sid=7; Path=/; HttpOnly"), ("content-length", "2")], vec![b"ok".to_vec()]));
        assert!(!safe.get(ANY, "").await?.contains("sid_binding"), "there is nothing to bind it to");
        let head = safe.get(ann, "").await?;
        assert!(head.contains("\r\nset-cookie: sid=7; path=/; httponly\r\n"), "{head}");
        let bound = exact(&mut safe.connect(ann).await?).await?;
        let other = exact(&mut safe.connect(bob).await?).await?;
        assert!(bound.len() == 43 && bound != other);
        let asks = |sid: &str, bound: &str| format!("Cookie: sid={sid}; sid_binding={bound}\r\n");
        assert!(is_ok(&safe.get(ann, &asks("7", &bound)).await?));
        for (client, cookies) in [
            (bob, asks("7", &bound)),
            (ANY, asks("7", &bound)),
            (ann, asks("8", &bound)),
            (ann, asks("7", "")),
            (ann, "Cookie: sid=7\r\n".to_owned()),
            (ann, format!("Cookie: sid=7; sid_binding={bound}; sid=8\r\n")),
            (ann, format!("Cookie: sid=7; sid_binding={bound}; sid_binding={other}\r\n")),
        ] {
            assert!(safe.get(client, &cookies).await?.starts_with("http/1.1 403"), "{cookies}");
        }
        Ok(())
    })
}

/// The proof that comes beside a session.
async fn exact(line: &mut Line) -> Result<String> {
    line.send(b"GET /r/a HTTP/1.1\r\nHost: open.example\r\n\r\n".to_vec()).await?;
    let mut all = Vec::new();
    while !all.ends_with(b"ok") && line.receive(&mut all).await? {}
    let text = String::from_utf8_lossy(&all).into_owned();
    let proof = text.split("sid_binding=").nth(1).and_then(|rest| rest.split(';').next());
    proof.map(str::to_owned).ok_or_else(|| invalid("nothing binds it"))
}

#[test]
fn a_backend_is_told_of_a_certificate_what_is_true() -> Result<()> {
    let wanted = [("forward_hash", "true"), ("forward_subject", "true"), ("forward_dns", "true")];
    with_tls("RequestClientCert", &[("cert", "xfcc", &wanted)], async |safe, Around { control, origin, .. }| {
        control.save_object(terms("known", "RequireAndVerifyClientCert", &["root"]), true)?;
        control.save_object(host("open", "", &["cert"]), true)?;
        control.save_object(host("known", "known", &["cert"]), true)?;
        let ann = made("ann", YEARS, Some(&safe.by))?;
        let der = CertificateDer::from_pem_slice(ann.0.as_bytes()).map_err(Error::internal)?;
        let hash = format!("x-forwarded-client-cert: hash={}", fingerprint(&der));
        let forged = "X-Forwarded-Client-Cert: Hash=1\r\n";
        assert!(is_ok(&safe.get(ANY, forged).await?) && !origin.shown.borrow().contains("client-cert"));
        assert!(is_ok(&safe.get(Client { shows: Some(&ann), ..ANY }, forged).await?));
        assert!(origin.shown.borrow().contains(&format!("{hash}\n")), "nobody checked what it says: {}", origin.shown.borrow());
        assert!(is_ok(&safe.get(Client { host: "known.example", shows: Some(&ann), ..ANY }, forged).await?));
        let whole = format!("{hash};subject=\"cn=ann\";dns=ann\n");
        assert!(origin.shown.borrow().contains(&whole), "{}", origin.shown.borrow());
        Ok(())
    })
}

#[test]
fn a_client_is_known_by_its_own_handshake_unless_a_proxy_made_it() -> Result<()> {
    let bind: Set<'_> = ("bind", "tls_binding", &[("secret", KEY)]);
    let said = "t13d1516h2_8daaf6152771_b186095e22b6";
    for (is_proxy, header, known) in [(false, said, "t13d"), (true, "", ""), (true, said, said)] {
        let trust = |env: &mut Env| env.trusted_proxies.retain(|_| is_proxy);
        with_tls_in(trust, "", &[bind], async |safe, Around { control, origin, .. }| {
            control.save_object(host("open", "", &["bind"]), true)?;
            assert!(is_ok(&safe.get(ANY, "").await?));
            assert!(origin.shown.borrow().contains("x-gateon-ja4: ge11nn00h1_"), "{}", origin.shown.borrow());
            assert!(is_ok(&safe.get(Client { protocol: None, ..ANY }, "").await?));
            assert!(origin.shown.borrow().contains("x-gateon-ja4: ge11nn0000_"), "{}", origin.shown.borrow());
            let head = safe.get(ANY, &format!("Cookie: session=1\r\nX-JA4-Fingerprint: {header}\r\n")).await?;
            assert!(head.starts_with("http/1.1 403"), "{head}");
            let mut found = Vec::new();
            for _ in 0..200 {
                control.tend_threats()?;
                found = control.findings(&v1::ListSecurityThreatsRequest::default())?.threats;
                if !found.is_empty() {
                    break;
                }
                kinetio::time::sleep(Duration::from_millis(5)).await;
            }
            let one = found.first().cloned().unwrap_or_default();
            assert_eq!((one.r#type.as_str(), one.category.as_str(), one.mitigated), ("tls_binding_mismatch", "auth", true));
            assert!(one.ja4.starts_with(known) && (one.ja4 == known || (!is_proxy && one.ja4 != said)), "{one:?}");
            Ok(())
        })?;
    }
    Ok(())
}
