// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Hosts are shown to be ours in a handshake (TLS-ALPN-01 of RFC 8737): an
//! authority that greets one as it does nobody else is presented a
//! certificate that says what it wants to see, and nothing else is done with
//! that connection.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use aws_lc_rs::digest::{SHA256, digest};
use beerus::{Error, Result};
use kinetio_http::tls::{Choice, Hello, ServerConfig};
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};

use super::acme::Prove;

/// What an authority says it wants to speak.
pub(super) const SPOKEN: &[u8] = b"acme-tls/1";

/// What the hosts are presented with that are being looked at.
#[derive(Debug, Default)]
pub struct Greeted(RwLock<BTreeMap<String, ServerConfig>>);

impl Greeted {
    /// How who says this is served, if it is an authority and asks for a
    /// host that is being looked at. It carries no mark: whoever goes on to
    /// ask for something has met no terms.
    pub(super) fn meet(&self, hello: &Hello<'_>) -> Option<Choice> {
        if hello.is_quic() || !hello.alpn().eq([SPOKEN]) {
            return None;
        }
        let host = hello.server_name()?.to_ascii_lowercase();
        self.0.read().unwrap_or_else(PoisonError::into_inner).get(&host).map(Choice::new)
    }
}

/// What is presented for `host` to show `proof`.
fn shown(host: &str, proof: &str) -> Result<ServerConfig> {
    let failed = |e: rcgen::Error| Error::internal_msg("no certificate could be made to show a host to be ours").with_cause(e);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(failed)?;
    let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(failed)?;
    params.distinguished_name = DistinguishedName::new();
    params.custom_extensions = vec![CustomExtension::new_acme_identifier(digest(&SHA256, proof.as_bytes()).as_ref())];
    let made = params.self_signed(&key).map_err(failed)?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = Arc::new(default_provider());
    let key = provider.key_provider.load_private_key(key).map_err(Error::internal)?;
    // It is not checked here. What it has to say is in an extension that
    // whoever does not know it has to refuse, and rustls does not.
    let pair = SingleCertAndKey::from(CertifiedKey::new(vec![made.der().clone()], key));
    let builder = rustls::ServerConfig::builder_with_provider(provider);
    let builder = builder.with_safe_default_protocol_versions().map_err(Error::internal)?;
    let mut config = builder.with_no_client_auth().with_cert_resolver(Arc::new(pair));
    config.alpn_protocols = vec![SPOKEN.to_vec()];
    // Nobody comes back to this.
    config.send_tls13_tickets = 0;
    Ok(ServerConfig::from_rustls(config))
}

/// Shows a host to be ours to who greets it. Only this gateway can: of
/// several behind one address another may be greeted.
pub(super) struct InHandshake<'a>(pub &'a Greeted);

impl Prove for InHandshake<'_> {
    const KIND: &str = "tls-alpn-01";

    async fn show(&self, host: &str, proof: &str) -> Result<String> {
        let (host, config) = (host.to_ascii_lowercase(), shown(host, proof)?);
        self.0.0.write().unwrap_or_else(PoisonError::into_inner).insert(host.clone(), config);
        Ok(host)
    }

    async fn hide(&self, shown: String) {
        self.0.0.write().unwrap_or_else(PoisonError::into_inner).remove(&shown);
    }
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, RootCertStore};

    use super::*;

    /// Whether who offers these protocols is met.
    fn is_met(greeted: &Greeted, offers: &[&[u8]], is_quic: bool) -> Result<bool> {
        let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()));
        let builder = builder.with_safe_default_protocol_versions().map_err(Error::internal)?;
        let mut config = builder.with_root_certificates(RootCertStore::empty()).with_no_client_auth();
        config.alpn_protocols = offers.iter().map(|one| one.to_vec()).collect();
        let name = ServerName::try_from("a.example").map_err(Error::internal)?;
        let mut client = ClientConnection::new(Arc::new(config), name).map_err(Error::internal)?;
        let mut wire = Vec::new();
        client.write_tls(&mut wire)?;
        // The framing of the one record that the greeting is in.
        let hello = Hello::parse(wire.get(5..).unwrap_or_default(), is_quic).ok().flatten();
        let hello = hello.ok_or_else(|| Error::internal_msg("it is no greeting"))?;
        Ok(greeted.meet(&hello).is_some())
    }

    #[test]
    fn only_who_offers_that_alone_is_met() -> Result<()> {
        let greeted = Greeted::default();
        assert!(!is_met(&greeted, &[SPOKEN], false)?, "nobody is looked at");
        kinetio::block_on(InHandshake(&greeted).show("A.example", "a proof"))?;
        assert!(is_met(&greeted, &[SPOKEN], false)?);
        assert!(!is_met(&greeted, &[SPOKEN], true)?);
        let h2: &[u8] = b"h2";
        for offers in [&[][..], &[h2, b"http/1.1"], &[SPOKEN, h2], &[h2, SPOKEN]] {
            assert!(!is_met(&greeted, offers, false)?, "{offers:?}");
        }
        Ok(())
    }
}
