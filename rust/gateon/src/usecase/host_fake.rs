// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A certificate authority that visits the hosts it signs for, and somebody
//! who looks what they present.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use beerus::{Error, Result};
use kinetio_http::tls::Hello;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, ServerConnection, SignatureScheme};

use super::cloudflare::ServicesAt;
use super::control::Control;
use super::publish_fake::{Fake, visit};
use crate::domain::on_demand;

/// The authority. It looks for every host at this address.
pub(crate) struct Visiting(Fake);

impl Visiting {
    /// The one `control` has certificates signed by from now on.
    pub(crate) fn of(control: &Control, at: SocketAddr) -> Result<Self> {
        let fake = Fake::new()?;
        fake.told().visits = Some(at);
        *control.services_at.lock().unwrap_or_else(PoisonError::into_inner) =
            ServicesAt { resolver: Some(at), patience: Duration::from_millis(60), ..ServicesAt::default() };
        Ok(Self(fake))
    }

    /// Its directory.
    pub(crate) fn directory(&self) -> String {
        format!("{}/acme/directory", self.0.url)
    }

    /// Whether it has been asked for anything.
    pub(crate) fn is_asked(&self) -> bool {
        !self.0.told().asked.is_empty()
    }

    /// Has it look elsewhere, where nobody is.
    pub(crate) fn loses_its_way(&self, is_lost: bool, at: SocketAddr) {
        self.0.told().visits = (!is_lost).then_some(at);
    }
}

/// What the host says to who visits it.
pub(crate) async fn says(at: SocketAddr, host: &'static str, path: &'static str) -> Result<String> {
    kinetio::spawn_blocking(move || visit(at, host, path)).await
}

/// Lets so many seconds pass for the certificate of `host`, which is due
/// then. Answers it, and why it was not renewed.
pub(crate) fn age(control: &Control, host: &str) -> Result<Option<(String, String)>> {
    let Some(held) = control.trust()?.managed(&on_demand::id(host))? else { return Ok(None) };
    control.trust()?.make_due(&held.id)?;
    Ok(Some((held.cert_pem, held.last_error)))
}

/// Takes what is presented, and keeps it.
#[derive(Debug, Default)]
struct Looker(Mutex<Option<Vec<u8>>>);

impl ServerCertVerifier for Looker {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(certificate.to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// The certificate a client sees that asks for `host` over TLS.
pub(crate) fn presented(control: &Arc<Control>, host: &str) -> Result<Option<Vec<u8>>> {
    let looker = Arc::new(Looker::default());
    let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()));
    let builder = builder.with_safe_default_protocol_versions().map_err(Error::internal)?;
    let config = builder.dangerous().with_custom_certificate_verifier(looker.clone()).with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(Error::internal)?;
    let mut client = ClientConnection::new(Arc::new(config), name).map_err(Error::internal)?;
    let mut wire = Vec::new();
    client.write_tls(&mut wire)?;
    // The framing of the one record that the greeting is in.
    let greeting = Hello::parse(wire.get(5..).unwrap_or_default(), false).ok().flatten();
    let choice = greeting.and_then(|hello| control.server_tls().map(|tls| tls.choose(&hello)).transpose());
    let Some(choice) = choice.transpose()? else { return Ok(None) };
    let mut server = ServerConnection::new(choice.for_quic(&[b"h2"])).map_err(Error::internal)?;
    server.read_tls(&mut wire.as_slice())?;
    for _ in 0..4 {
        let mut wire = Vec::new();
        client.write_tls(&mut wire)?;
        server.read_tls(&mut wire.as_slice())?;
        if server.process_new_packets().is_err() {
            break;
        }
        let mut wire = Vec::new();
        server.write_tls(&mut wire)?;
        client.read_tls(&mut wire.as_slice())?;
        client.process_new_packets().map_err(Error::internal)?;
    }
    Ok(looker.0.lock().unwrap_or_else(PoisonError::into_inner).take())
}
