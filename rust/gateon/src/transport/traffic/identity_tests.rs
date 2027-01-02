// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who the gateway is to a backend that asks for its certificate.

use std::net::SocketAddr;
use std::sync::Arc;

use beerus::{Error, Result};
use gateon_proto::v1::{self, TlsClientCertSelectionStrategy as Strategy};
use kinetio::net::TcpListener;
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Config, CoreServer, Request, Response, Service, StatusCode};
use rcgen::{Issuer, KeyPair};
use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;

use super::tests::{Around, ask, with_all};
use super::tls_tests::YEARS;
use crate::domain::certificate::fingerprint;
use crate::usecase::Control;
use crate::usecase::certificate_tests::{Made, authority, made};
use crate::usecase::object_tests::service;

/// Says whose certificate it was shown, and maybe hangs up: then the next
/// request needs a handshake, which could go on with an earlier session.
struct Teller(bool);

impl Service for Teller {
    async fn call(&self, req: Request<'_>) -> Response {
        let shown = req.tls().and_then(|tls| tls.certificates.first()).map_or_else(String::new, |shown| fingerprint(shown));
        let answer = Response::new(StatusCode::OK).body(shown.into_bytes());
        if self.0 { answer.header("connection", "close") } else { answer }
    }
}

fn der(pem: &str) -> Result<CertificateDer<'static>> {
    CertificateDer::from_pem_slice(pem.as_bytes()).map_err(Error::internal)
}

/// How the backend does TLS: nobody gets in without a certificate of `root`.
fn strict(root: &str, Made(certificate, key): &Made, protocol: &[u8]) -> Result<Arc<ServerConfig>> {
    let mut roots = RootCertStore::empty();
    roots.add(der(root)?).map_err(Error::internal)?;
    let provider = Arc::new(default_provider());
    let clients = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build();
    let server = rustls::ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions();
    let server = server.map_err(Error::internal)?.with_client_cert_verifier(clients.map_err(Error::internal)?);
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(Error::internal)?;
    let mut server = server.with_single_cert(vec![der(certificate)?], key).map_err(Error::internal)?;
    server.alpn_protocols = vec![protocol.to_vec()];
    Ok(Arc::new(ServerConfig::from_rustls(server)))
}

/// The gateway and a backend behind it, whose certificates have one
/// authority.
struct Scene {
    by: Issuer<'static, KeyPair>,
    root: String,
    at: SocketAddr,
    /// Whose certificate has which fingerprint.
    prints: Vec<(&'static str, String)>,
}

impl Scene {
    /// Makes a certificate, and says where it and its key are.
    fn pair(&mut self, control: &Control, name: &'static str) -> Result<(String, String)> {
        let Made(certificate, key) = made(name, YEARS, Some(&self.by))?;
        self.prints.push((name, fingerprint(&der(&certificate)?)));
        let keep = |file: String, text: &str| control.store_certificate(&file, text.as_bytes()).map(|stored| stored.path);
        Ok((keep(format!("{name}.crt"), &certificate)?, keep(format!("{name}.key"), &key)?))
    }

    /// The gateway is "one" to the backend for this host or header, and
    /// "usual" otherwise.
    fn set(&mut self, control: &Control, scheme: &str, strategy: Strategy) -> Result<()> {
        let ((cert_file, key_file), (own_cert, own_key)) = (self.pair(control, "usual")?, self.pair(control, "one")?);
        let mut one = v1::TlsClientIdentity { id: "one".into(), cert_file: own_cert, key_file: own_key, ..<_>::default() };
        if strategy == Strategy::ByHost {
            one.match_hosts = vec!["Shop.Example".to_owned()];
        } else {
            (one.match_header, one.match_header_value) = ("x-tenant".to_owned(), "acme".to_owned());
        }
        let tls = v1::TlsClientConfig {
            enabled: true,
            ca_file: control.store_certificate("root.crt", self.root.as_bytes())?.path,
            server_name: "app.example".into(),
            cert_file,
            key_file,
            cert_selection_strategy: strategy,
            cert_identities: vec![one],
            ..v1::TlsClientConfig::default()
        };
        let app = v1::Service { tls_client_config: Some(tls), ..service("app", &format!("{scheme}://{}", self.at)) };
        control.save_object(app, true).map(drop)
    }
}

#[test]
fn a_backend_is_shown_the_certificate_that_is_for_the_request() -> Result<()> {
    // Only the middleware may say who the gateway is, and it says so of some.
    let tenant = ("tenant", "headers", &[("set_request_X-Tenant", "acme")][..]);
    let other = ("tenant", "headers", &[("set_request_X-Tenant", "globex")][..]);
    for (protocol, scheme) in [(&b"http/1.1"[..], "https"), (b"h2", "h2")] {
        for (strategy, middlewares, asks) in [
            (
                Strategy::ByHost,
                &[][..],
                &[("shop.example", "", "one"), ("SHOP.example:80", "", "one"), ("b.example", "X-Tenant: acme", "usual")][..],
            ),
            (Strategy::ByHeader, &[tenant][..], &[("shop.example", "X-Tenant: other", "one")][..]),
            (Strategy::ByHeader, &[other][..], &[("shop.example", "", "usual")][..]),
            (Strategy::ByHeader, &[][..], &[("shop.example", "X-Tenant: acme", "usual"), ("b.example", "", "usual")][..]),
        ] {
            let test = async |to: SocketAddr, Around { control, .. }: Around| {
                let (by, root) = authority("Backends")?;
                let listener = TcpListener::bind("127.0.0.1:0")?;
                let server = CoreServer::new(Teller(scheme == "https"), Config::default());
                let terms = strict(&root, &made("app.example", YEARS, Some(&by))?, protocol)?;
                let mut scene = Scene { by, root, at: listener.local_addr()?, prints: Vec::new() };
                let server = server.listen_tls(listener, terms);
                let served = kinetio::spawn(async move { drop(server.serve().await) });
                scene.set(&control, scheme, strategy)?;
                // Twice, over connections that are there by then.
                for (host, header, wanted) in asks.iter().chain(asks.iter()) {
                    let (head, body) = ask(to, &format!("GET /r/a\nHost: {host}\n{header}"), "").await?;
                    let shown = scene.prints.iter().find(|(_, print)| print.as_bytes() == body).map(|(name, _)| *name);
                    assert_eq!(shown, Some(*wanted), "{scheme} {strategy:?} {host} {header}: {head}");
                }
                served.abort();
                Ok(())
            };
            with_all(|_| Ok(()), middlewares, test)?;
        }
    }
    Ok(())
}
