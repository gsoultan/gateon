// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is presented over TLS, and what is asked of a client: by the name it
//! asks for.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use beerus::{Error, Result};
use gateon_proto::v1::{self, TlsConfig};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::version::{TLS12, TLS13};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig, SignatureScheme};

use super::control::Control;
use super::files::Files;
use super::plan::Way;
use super::trust::MANAGED;
use crate::domain::certificate;
use crate::domain::fail::invalid;
use crate::domain::on_demand;
use crate::domain::rule::is_host;

/// What is spoken over TLS when nobody says.
const SPOKEN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// The certificates one host can be served with.
#[derive(Clone, Debug, Default)]
struct Several(Vec<Arc<CertifiedKey>>);

impl Several {
    /// The one for `name` that the client can check, or else the first it
    /// can check: it says itself that the name is another.
    fn choose(&self, name: Option<&str>, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let usable = || self.0.iter().filter(|pair| pair.key.choose_scheme(schemes).is_some());
        let named = name.and_then(|name| usable().find(|pair| pair.cert.first().is_some_and(|c| certificate::is_for(c, name))));
        named.or_else(|| usable().next()).cloned()
    }
}

impl ResolvesServerCert for Several {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.choose(hello.server_name(), hello.signature_schemes())
    }
}

/// What one host's clients meet.
#[derive(Clone, Debug)]
struct Presented {
    host: String,
    certificates: Several,
    /// The set of options that applies, if one does.
    option: Option<String>,
}

/// What each host's clients meet.
#[derive(Debug, Default)]
pub struct Secured {
    hosts: Vec<Presented>,
    usual: Several,
    /// The hosts that should have a certificate and have none yet.
    pub lacking: Vec<String>,
}

/// The conditions of a handshake.
struct Terms<'a> {
    least: &'a str,
    most: &'a str,
    suites: &'a [String],
    auth: &'a str,
    authorities: Vec<&'a v1::ClientAuthority>,
}

impl Secured {
    /// Reads what the routes and the settings say. What cannot be presented
    /// is said in `troubles`, and left out.
    pub fn read(
        ways: &[(&v1::Route, Arc<Way>)],
        options: &BTreeMap<String, Arc<v1::TLSOption>>,
        (settings, wanted): (&TlsConfig, &BTreeSet<String>),
        files: &Files<'_>,
        troubles: &mut Vec<String>,
    ) -> Self {
        let mut pairs = BTreeMap::new();
        for one in &settings.certificates {
            match load(one, files) {
                Ok(pair) => drop(pairs.insert(one.id.as_str(), Arc::new(pair))),
                Err(e) => troubles.push(format!("certificate {:?} is not presented: {}", one.id, e.message)),
            }
        }
        let mut hosts = Vec::new();
        for (route, way) in ways {
            let (Some(tls), Some(host)) = (&route.tls, way.rule.host()) else { continue };
            let certificates = Several(tls.certificate_ids.iter().filter_map(|id| pairs.get(id.as_str()).cloned()).collect());
            let option = Some(tls.option_id.clone()).filter(|id| !id.is_empty());
            let is_strict = option.as_ref().and_then(|id| options.get(id)).is_some_and(|o| o.sni_strict);
            // Without a certificate of its own it is served with the usual
            // ones, and its options hold all the same.
            if (!certificates.0.is_empty() || option.is_some()) && !(is_strict && host.starts_with('*')) {
                hosts.push(Presented { host: host.to_owned(), certificates, option });
            }
        }
        let mut this = Self { hosts, usual: Several(pairs.into_values().collect()), lacking: Vec::new() };
        for host in wanted {
            let id = on_demand::id(host);
            let file = |end: &str| format!("{MANAGED}/{id}.{end}");
            let one = v1::Certificate { cert_file: file("crt"), key_file: file("key"), ..v1::Certificate::default() };
            match load(&one, files) {
                Ok(pair) => this.present(host, &Several(vec![Arc::new(pair)])),
                Err(_) => this.lacking.push(host.clone()),
            }
        }
        // A name of its own goes before every name of a domain.
        this.hosts.sort_by_key(|one| one.host.starts_with('*'));
        this
    }

    /// Has `host` present these, on the terms that it has already.
    fn present(&mut self, host: &str, certificates: &Several) {
        let mut is_there = false;
        for one in self.hosts.iter_mut().filter(|one| one.host.eq_ignore_ascii_case(host)) {
            is_there = true;
            if one.certificates.0.is_empty() {
                one.certificates = certificates.clone();
            }
        }
        if !is_there {
            let option = self.of(Some(host)).and_then(|one| one.option.clone());
            self.hosts.push(Presented { host: host.to_owned(), certificates: certificates.clone(), option });
        }
    }

    fn of(&self, name: Option<&str>) -> Option<&Presented> {
        let name = name?;
        self.hosts.iter().find(|one| is_host(&one.host, name))
    }
}

fn load(one: &v1::Certificate, files: &Files<'_>) -> Result<CertifiedKey> {
    let mut pair = certificate::pair(&files.read("cert_file", &one.cert_file)?, &files.read("key_file", &one.key_file)?)?;
    if !one.ca_file.is_empty() {
        let above = certificate::chain(&files.read("ca_file", &one.ca_file)?)?;
        for certificate in above {
            if !pair.cert.contains(&certificate) {
                pair.cert.push(certificate);
            }
        }
    }
    Ok(pair)
}

/// The provider, with the suites that are wanted. TLS 1.3 has only good ones,
/// and they are not chosen.
fn provider(suites: &[String]) -> Result<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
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

fn verifier(terms: &Terms<'_>, files: &Files<'_>, provider: &Arc<CryptoProvider>) -> Result<Option<Arc<dyn ClientCertVerifier>>> {
    let any = |is_needed| -> Arc<dyn ClientCertVerifier> { Arc::new(Anybody { provider: provider.clone(), is_needed }) };
    let is_needed = match terms.auth {
        "" | "NoClientCert" => return Ok(None),
        "RequestClientCert" => return Ok(Some(any(false))),
        "RequireAnyClientCert" => return Ok(Some(any(true))),
        "VerifyClientCertIfGiven" => false,
        "RequireAndVerifyClientCert" => true,
        other => return Err(invalid(format!("client_auth_type {other:?} is none there is"))),
    };
    let mut roots = RootCertStore::empty();
    for authority in &terms.authorities {
        for root in certificate::chain(&files.read("ca_file", &authority.ca_file)?)? {
            roots.add(root).map_err(|e| invalid(format!("client authority {:?}: {e}", authority.id)))?;
        }
    }
    let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
    let builder = if is_needed { builder } else { builder.allow_unauthenticated() };
    builder.build().map(Some).map_err(|e| invalid(format!("no client certificate could be checked: {e}")))
}

fn config(terms: &Terms<'_>, files: &Files<'_>, certificates: Arc<dyn ResolvesServerCert>) -> Result<ServerConfig> {
    let provider = Arc::new(provider(terms.suites)?);
    let versions: &[_] = match (terms.least, terms.most) {
        (_, "TLS1.2") => &[&TLS12],
        ("TLS1.3", _) => &[&TLS13],
        _ => &[&TLS13, &TLS12],
    };
    let verifier = verifier(terms, files, &provider)?;
    let builder = ServerConfig::builder_with_provider(provider).with_protocol_versions(versions).map_err(Error::internal)?;
    let builder = match verifier {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(certificates);
    config.alpn_protocols = SPOKEN.iter().map(|p| p.to_vec()).collect();
    // A session can go on at any core. Its key is this configuration's
    // alone: one that began without a client certificate is none that needs
    // one.
    config.ticketer = aws_lc_rs::Ticketer::new().map_err(Error::internal)?;
    Ok(config)
}

/// The certificates of the plan in force, by the name a client asks for.
struct Presenting(Arc<Control>);

impl fmt::Debug for Presenting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Presenting")
    }
}

impl ResolvesServerCert for Presenting {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let plan = self.0.plan();
        let (name, schemes) = (hello.server_name(), hello.signature_schemes());
        match plan.secured.of(name) {
            // Its options may ask for a client certificate, or a version, and
            // that has been settled by now. Serving it would be serving it
            // without them.
            Some(one) if one.option.is_some() => None,
            Some(one) if !one.certificates.0.is_empty() => one.certificates.choose(name, schemes),
            _ => plan.secured.usual.choose(name, schemes),
        }
    }
}

impl Control {
    /// What the entrypoints do TLS with.
    ///
    /// # Errors
    /// Which of the settings cannot be put in force.
    pub fn server_tls(self: &Arc<Self>) -> Result<ServerConfig> {
        let settings = self.config();
        let tls = settings.tls.clone().unwrap_or_default();
        let terms = Terms {
            least: &tls.min_tls_version,
            most: &tls.max_tls_version,
            suites: &tls.cipher_suites,
            auth: &tls.client_auth_type,
            authorities: tls.client_authorities.iter().collect(),
        };
        config(&terms, &Files::of(&self.env), Arc::new(Presenting(self.clone())))
    }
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
