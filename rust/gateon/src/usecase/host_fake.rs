// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A certificate authority that visits the hosts it signs for, and somebody
//! who looks what they present.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use beerus::{Error, Result};
use kinetio_http::tls::Hello;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, ServerConnection, SignatureScheme, StreamOwned};

use super::acme::Prove;
use super::cloudflare::ServicesAt;
use super::control::Control;
use super::greeted::{InHandshake, SPOKEN};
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

/// Has `host` present what shows it to be ours, until that is taken back.
pub(crate) async fn show(control: &Control, host: &str, is_shown: bool) -> Result<()> {
    let by = InHandshake(&control.mark.greeted);
    if is_shown {
        return by.show(host, "a proof").await.map(drop);
    }
    by.hide(host.to_owned()).await;
    Ok(())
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

/// How a client does TLS that only looks.
fn looking(looker: Arc<Looker>) -> Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()));
    let builder = builder.with_safe_default_protocol_versions().map_err(Error::internal)?;
    Ok(builder.dangerous().with_custom_certificate_verifier(looker).with_no_client_auth())
}

/// A connection over TLS.
type Line = StreamOwned<ClientConnection, TcpStream>;

/// Greets `host` at this address as an authority does, and answers with the
/// certificate it presents.
fn reach(at: SocketAddr, host: &str) -> Result<(Line, Option<Vec<u8>>)> {
    let looker = Arc::new(Looker::default());
    let mut config = looking(looker.clone())?;
    config.alpn_protocols = vec![SPOKEN.to_vec()];
    let name = ServerName::try_from(host.to_owned()).map_err(Error::internal)?;
    let mut client = ClientConnection::new(Arc::new(config), name).map_err(Error::internal)?;
    let mut stream = TcpStream::connect(at)?;
    while client.is_handshaking() {
        client.complete_io(&mut stream)?;
    }
    let is_agreed = client.alpn_protocol() == Some(SPOKEN);
    let seen = looker.0.lock().unwrap_or_else(PoisonError::into_inner).take().filter(|_| is_agreed);
    Ok((StreamOwned::new(client, stream), seen))
}

/// The certificate that `host` presents to an authority, if it agrees to
/// speak with one.
pub(crate) fn greet(at: SocketAddr, host: &str) -> Result<Option<Vec<u8>>> {
    reach(at, host).map(|(_, seen)| seen)
}

/// What is said to who greets it like that and then asks for something.
pub(crate) fn ask_greeted(at: SocketAddr, host: &str, path: &str) -> Result<String> {
    let (mut stream, _) = reach(at, host)?;
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())?;
    let mut said = String::new();
    stream.read_to_string(&mut said)?;
    Ok(said)
}

/// The certificate a client sees that asks for `host` over TLS.
pub(crate) fn presented(control: &Arc<Control>, host: &str) -> Result<Option<Vec<u8>>> {
    let looker = Arc::new(Looker::default());
    let config = looking(looker.clone())?;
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
