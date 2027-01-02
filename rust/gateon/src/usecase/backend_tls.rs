// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! TLS to a backend, as its service says it is spoken.

use std::sync::Arc;

use beerus::{Error, Result};
use gateon_proto::v1::{TlsClientCertSelectionStrategy as Strategy, TlsClientConfig, TlsClientIdentity};
use kinetio_http::tls::ClientConfig;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::SingleCertAndKey;
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};

use super::files::Files;
use crate::domain::certificate;
use crate::domain::fail::invalid;
use crate::domain::target::split;

/// Takes any certificate, for a service whose operator said so. That the
/// server has its key is still checked.
#[derive(Debug)]
struct Anyone(Arc<CryptoProvider>);

type Signed = std::result::Result<HandshakeSignatureValid, rustls::Error>;

impl ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], by: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> Signed {
        verify_tls12_signature(message, by, signed, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], by: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> Signed {
        verify_tls13_signature(message, by, signed, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Who a server may be: whom the host trusts, or the service's own
/// authority, without those on its list.
fn verifier(tls: &TlsClientConfig, files: &Files<'_>) -> Result<Option<Arc<dyn ServerCertVerifier>>> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    if tls.skip_verify {
        if !tls.crl_file.is_empty() {
            return Err(invalid("a revocation list says nothing of a certificate that is not verified"));
        }
        return Ok(Some(Arc::new(Anyone(provider))));
    }
    if tls.ca_file.is_empty() {
        let has_list = !tls.crl_file.is_empty();
        return if has_list { Err(invalid("a revocation list needs the ca_file it is signed by")) } else { Ok(None) };
    }
    let mut roots = RootCertStore::empty();
    for root in certificate::chain(&files.read("ca_file", &tls.ca_file)?)? {
        roots.add(root).map_err(|e| invalid(format!("ca_file {}: {e}", tls.ca_file)))?;
    }
    let mut verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider);
    if !tls.crl_file.is_empty() {
        let list = certificate::revocations(&files.read("crl_file", &tls.crl_file)?)?;
        // The list is the authority's, so it says nothing of those below it.
        verifier = verifier.with_crls([list]).allow_unknown_revocation_status().enforce_revocation_expiration();
    }
    let verifier = verifier.build().map_err(|e| invalid(format!("crl_file {}: {e}", tls.crl_file)))?;
    Ok(Some(verifier))
}

/// Somebody the gateway can be to a backend, and for which requests.
#[derive(Debug)]
pub struct Identity {
    /// The hosts they are for; none where a header says it.
    hosts: Vec<String>,
    /// The header that says it, and what it has to say if not just anything.
    header: (String, String),
    /// What TLS is made with then, or why it cannot be.
    pub tls: Option<Terms>,
    /// The same for those that speak HTTP/2.
    pub multiplexed: Option<Terms>,
}

/// What TLS to a backend is made with, or why it cannot be.
pub type Terms = std::result::Result<ClientConfig, String>;

impl Identity {
    /// Those that `tls` names, where the backends need TLS for HTTP/1.1 and
    /// for HTTP/2.
    pub fn all(tls: Option<&TlsClientConfig>, files: &Files<'_>, (needs, needs_multiplexed): (bool, bool)) -> Vec<Self> {
        let Some(tls) = tls.filter(|tls| tls.enabled) else { return Vec::new() };
        let by_host = tls.cert_selection_strategy == Strategy::ByHost;
        let read = |of: &TlsClientIdentity| {
            let (cert_file, key_file) = (of.cert_file.clone(), of.key_file.clone());
            let own = TlsClientConfig { cert_file, key_file, cert_identities: Vec::new(), ..tls.clone() };
            let terms = |protocol: &[u8]| client(Some(&own), files, protocol).map_err(|e| e.message.to_string());
            Self {
                hosts: if by_host { of.match_hosts.iter().map(|host| bare(host)).collect() } else { Vec::new() },
                header: if by_host { <_>::default() } else { (of.match_header.clone(), of.match_header_value.clone()) },
                tls: needs.then(|| terms(b"http/1.1")),
                multiplexed: needs_multiplexed.then(|| terms(b"h2")),
            }
        };
        tls.cert_identities.iter().map(read).collect()
    }

    /// The header that says whether it is this one.
    pub fn header(&self) -> Option<&str> {
        Some(self.header.0.as_str()).filter(|name| !name.is_empty())
    }

    /// Whether it is for a request to this host with these headers.
    pub fn is_for<'a>(&self, host: &str, header: impl Fn(&str) -> Option<&'a str>) -> bool {
        let (name, wanted) = &self.header;
        let is_said = |said: &str| !said.is_empty() && (wanted.is_empty() || said == wanted);
        if name.is_empty() { self.hosts.contains(&bare(host)) } else { header(name).is_some_and(is_said) }
    }

    /// Why it cannot be, if it cannot.
    pub fn trouble(&self) -> Option<&str> {
        [&self.tls, &self.multiplexed].into_iter().flatten().find_map(|terms| terms.as_ref().err().map(String::as_str))
    }
}

/// A host as it is compared: without its port, and in small letters.
fn bare(host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    split(&host).map_or(host.clone(), |(name, _)| name.to_owned())
}

/// What a connection to a backend is made with: `tls`, or what any client
/// does when there is none, speaking `protocol`.
///
/// # Errors
/// Which of the files it names will not do.
pub fn client(tls: Option<&TlsClientConfig>, files: &Files<'_>, protocol: &[u8]) -> Result<ClientConfig> {
    config(tls, files)?.alpn(&[protocol]).map_err(Error::internal)
}

/// The same for who speaks a protocol that has no name.
///
/// # Errors
/// As for [`client`].
pub fn config(tls: Option<&TlsClientConfig>, files: &Files<'_>) -> Result<ClientConfig> {
    let usual = ClientConfig::system().map_err(Error::internal)?;
    Ok(match tls.filter(|tls| tls.enabled) {
        None => usual,
        Some(tls) => {
            let mut config = rustls::ClientConfig::clone(usual.rustls());
            if let Some(verifier) = verifier(tls, files)? {
                config.dangerous().set_certificate_verifier(verifier);
            }
            if !tls.cert_file.is_empty() {
                let (chain, key) = (files.read("cert_file", &tls.cert_file)?, files.read("key_file", &tls.key_file)?);
                config.client_auth_cert_resolver = Arc::new(SingleCertAndKey::from(certificate::pair(&chain, &key)?));
            }
            ClientConfig::from_rustls(config)
        }
    })
}
