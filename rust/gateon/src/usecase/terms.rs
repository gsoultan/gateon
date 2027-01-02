// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a client has to do in a handshake, and what it is known by after.

use std::collections::BTreeMap;
use std::sync::Arc;

use aws_lc_rs::digest::{Context, SHA256};
use beerus::{Error, Result};
use gateon_proto::v1::{self, TlsConfig};
use kinetio_http::tls::{self, Choice, Hello};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, aws_lc_rs as provided, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ResolvesServerCert, WebPkiClientVerifier};
use rustls::version::{TLS12, TLS13};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig, SignatureScheme};

use super::files::Files;
use crate::domain::certificate;
use crate::domain::fail::invalid;
use crate::domain::fingerprint::{Greeting, is_grease, ja4};

/// What is spoken over TLS when nobody says.
const SPOKEN: [&str; 2] = ["h2", "http/1.1"];

/// The conditions of a handshake.
#[derive(Debug)]
pub struct Terms<'a> {
    /// The set of options they are of; empty for the gateway's own.
    option: &'a str,
    least: &'a str,
    most: &'a str,
    suites: &'a [String],
    is_ours_first: bool,
    protocols: Vec<&'a str>,
    auth: &'a str,
    authorities: Vec<CertificateDer<'static>>,
}

/// Terms that can be kept.
#[derive(Debug)]
pub struct Ready {
    mark: [u8; 32],
    config: tls::ServerConfig,
    is_checked: bool,
}

/// What is known of a connection since its handshake.
#[derive(Debug)]
pub struct Met {
    terms: [u8; 32],
    /// Whether a certificate that the client showed is of an authority the
    /// operator named. If not, it has the key to it, and that is all.
    pub is_checked: bool,
    /// Whether what is spoken was agreed on.
    pub is_agreed: bool,
    /// What its TLS can be told by.
    pub ja4: String,
}

/// The text of a setting, or else that of the gateway.
fn or<'a>(own: &'a str, usual: &'a str) -> &'a str {
    if own.is_empty() { usual } else { own }
}

impl<'a> Terms<'a> {
    /// The gateway's own, or those of a set of options: what that does not
    /// say is as the gateway has it.
    ///
    /// # Errors
    /// When a client authority cannot be had. Nobody is let in who would
    /// have been checked against it.
    pub fn read(settings: &'a TlsConfig, option: Option<&'a v1::TLSOption>, files: &Files<'_>) -> Result<Self> {
        let own = |text: fn(&v1::TLSOption) -> &str| option.map_or("", text);
        let list = |list: fn(&v1::TLSOption) -> &[String]| option.map_or(&[][..], list);
        let auth = or(own(|o| &o.client_auth_type), &settings.client_auth_type);
        let known = &settings.client_authorities;
        let mut named: Vec<&v1::ClientAuthority> = known.iter().collect();
        let (wanted, suites) = (list(|o| &o.client_authority_ids), list(|o| &o.cipher_suites));
        if !wanted.is_empty() {
            let find = |id: &String| {
                known.iter().find(|a| a.id == *id).ok_or_else(|| invalid(format!("there is no client authority {id:?}")))
            };
            named = wanted.iter().map(find).collect::<Result<_>>()?;
        }
        let mut authorities = Vec::new();
        for one in named.into_iter().filter(|_| is_checking(auth)) {
            authorities.extend(certificate::chain(&files.read("ca_file", &one.ca_file)?)?);
        }
        let named: Vec<_> = list(|o| &o.alpn_protocols).iter().map(|p| p.trim()).collect();
        Ok(Self {
            option: own(|o| &o.id),
            least: or(own(|o| &o.min_tls_version), &settings.min_tls_version),
            most: or(own(|o| &o.max_tls_version), &settings.max_tls_version),
            suites: if suites.is_empty() { &settings.cipher_suites } else { suites },
            is_ours_first: option.is_some_and(|o| o.prefer_server_cipher_suites),
            protocols: if named.is_empty() { SPOKEN.to_vec() } else { named },
            auth,
            authorities,
        })
    }

    /// What tells them from any others.
    fn mark(&self) -> [u8; 32] {
        let mut all = Context::new(&SHA256);
        let mut put = |part: &[u8]| {
            all.update(&(part.len() as u64).to_be_bytes());
            all.update(part);
        };
        let order = if self.is_ours_first { "ours" } else { "theirs" };
        [self.option, self.least, self.most, self.auth, order].iter().for_each(|part| put(part.as_bytes()));
        put(&(self.suites.len() as u64).to_be_bytes());
        self.suites.iter().for_each(|suite| put(suite.as_bytes()));
        put(&(self.protocols.len() as u64).to_be_bytes());
        self.protocols.iter().for_each(|protocol| put(protocol.as_bytes()));
        self.authorities.iter().for_each(|one| put(one));
        let mut mark = [0; 32];
        mark.iter_mut().zip(all.finish().as_ref()).for_each(|(to, from)| *to = *from);
        mark
    }

    /// Makes them ready, to serve with these certificates. Sessions that
    /// began on the same terms `before` can go on.
    ///
    /// # Errors
    /// When they leave nothing to agree on.
    pub fn ready(&self, certificates: Arc<dyn ResolvesServerCert>, before: &BTreeMap<String, Result<Ready>>) -> Result<Ready> {
        let mark = self.mark();
        let mut config = self.config(certificates)?;
        let known = before.get(self.option).and_then(|ready| ready.as_ref().ok()).filter(|ready| ready.mark == mark);
        config.ticketer = match known {
            Some(ready) => ready.config.rustls().ticketer.clone(),
            // A session can go on at any core. The key is these terms'
            // alone: one that began without a client certificate is none
            // where one is needed.
            None => provided::Ticketer::new().map_err(Error::internal)?,
        };
        Ok(Ready { mark, config: tls::ServerConfig::from_rustls(config), is_checked: is_checking(self.auth) })
    }

    fn config(&self, certificates: Arc<dyn ResolvesServerCert>) -> Result<ServerConfig> {
        let provider = Arc::new(provider(self.suites)?);
        let versions: &[_] = match (self.least, self.most) {
            (_, "TLS1.2") => &[&TLS12],
            ("TLS1.3", _) => &[&TLS13],
            _ => &[&TLS13, &TLS12],
        };
        let verifier = self.verifier(&provider)?;
        let builder = ServerConfig::builder_with_provider(provider).with_protocol_versions(versions);
        let builder = builder.map_err(|e| invalid(format!("no TLS can be spoken on these terms: {e}")))?;
        let builder = match verifier {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut config = builder.with_cert_resolver(certificates);
        config.ignore_client_order = self.is_ours_first;
        config.alpn_protocols = self.protocols.iter().filter(|p| SPOKEN.contains(p)).map(|p| p.as_bytes().to_vec()).collect();
        Ok(config)
    }

    fn verifier(&self, provider: &Arc<CryptoProvider>) -> Result<Option<Arc<dyn ClientCertVerifier>>> {
        let any = |is_needed| -> Arc<dyn ClientCertVerifier> { Arc::new(Anybody { provider: provider.clone(), is_needed }) };
        let is_needed = match self.auth {
            "" | "NoClientCert" => return Ok(None),
            "RequestClientCert" => return Ok(Some(any(false))),
            "RequireAnyClientCert" => return Ok(Some(any(true))),
            "VerifyClientCertIfGiven" => false,
            "RequireAndVerifyClientCert" => true,
            other => return Err(invalid(format!("client_auth_type {other:?} is none there is"))),
        };
        let mut roots = RootCertStore::empty();
        for root in &self.authorities {
            roots.add(root.clone()).map_err(|e| invalid(format!("a client authority cannot be used: {e}")))?;
        }
        let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
        let builder = if is_needed { builder } else { builder.allow_unauthenticated() };
        builder.build().map(Some).map_err(|e| invalid(format!("no client certificate could be checked: {e}")))
    }
}

/// Whether a certificate is checked against the authorities.
fn is_checking(auth: &str) -> bool {
    matches!(auth, "VerifyClientCertIfGiven" | "RequireAndVerifyClientCert")
}

impl Ready {
    /// What TLS is done with.
    pub fn config(&self) -> &tls::ServerConfig {
        &self.config
    }

    /// Meets a client that says this.
    pub fn meet(&self, hello: &Hello<'_>) -> Choice {
        let greeting = Greeting {
            is_quic: hello.is_quic(),
            version: hello.supported_versions().filter(|v| !is_grease(*v)).max().unwrap_or(hello.legacy_version()),
            suites: hello.cipher_suites().collect(),
            extensions: hello.extensions().map(|(number, _)| number).collect(),
            protocol: hello.alpn().next(),
            schemes: hello.signature_schemes().collect(),
        };
        let is_agreed = greeting.protocol.is_some() && !self.config.rustls().alpn_protocols.is_empty();
        let met = Met { terms: self.mark, is_checked: self.is_checked, is_agreed, ja4: ja4(greeting) };
        Choice::new(&self.config).mark(Arc::new(met))
    }

    /// Whether a connection was made on these terms.
    pub fn is_met(&self, met: &Met) -> bool {
        self.mark == met.terms
    }
}

/// The provider, with the suites that are wanted. TLS 1.3 has only good ones,
/// and they are not chosen.
fn provider(suites: &[String]) -> Result<CryptoProvider> {
    let mut provider = provided::default_provider();
    if suites.is_empty() {
        return Ok(provider);
    }
    let is_wanted = |name: &str| suites.iter().any(|s| s.trim().trim_start_matches("TLS_") == name.trim_start_matches("TLS_"));
    provider.cipher_suites.retain(|suite| {
        let name = format!("{:?}", suite.suite());
        name.starts_with("TLS13_") || is_wanted(&name)
    });
    Ok(provider)
}

/// Takes a client certificate of any authority. The client has to have its
/// key, and that is all that is known of it.
#[derive(Debug)]
struct Anybody {
    provider: Arc<CryptoProvider>,
    is_needed: bool,
}

impl ClientCertVerifier for Anybody {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        self.is_needed
    }

    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
