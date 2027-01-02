// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The certificates the gateway has others sign for its routes.

use beerus::{Error, Result};
use gateon_proto::v1::CertificateSource as Source;
use rcgen::{CertificateParams, CertificateSigningRequest, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256, RsaKeySize};

/// What the settings call one starts with this, and then comes its id.
pub const PREFIX: &str = "managed-";
/// What the id of a zone's certificate starts with.
pub const ZONE: &str = "origin-pull-";
/// One that lasts a year is renewed this long before it ends, in seconds.
pub const RENEWED: i64 = 30 * 86_400;

/// Who signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// Cloudflare, for itself alone.
    Cloudflare,
    /// Let's Encrypt, shown a record of the zone.
    LetsEncrypt,
    /// Let's Encrypt, shown an answer of the host itself: at a path of it,
    /// or in a handshake.
    OverHttp,
    /// This gateway, for Cloudflare to show.
    OriginPull,
}

impl Signer {
    /// All of them.
    pub const ALL: [Self; 4] = [Self::Cloudflare, Self::LetsEncrypt, Self::OverHttp, Self::OriginPull];

    /// Its name, where it is stored.
    pub fn name(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare_origin_ca",
            Self::LetsEncrypt => "acme_dns01",
            Self::OverHttp => "acme_http01",
            Self::OriginPull => "gateon_origin_pull",
        }
    }

    /// The one of this name.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|signer| signer.name() == name)
    }

    /// Who signs for a route that has its certificate from here; none when
    /// it is had after the route was saved.
    pub fn of(source: Source) -> Option<Self> {
        match source {
            Source::CloudflareOriginCa => Some(Self::Cloudflare),
            Source::AcmeDns01Cloudflare => Some(Self::LetsEncrypt),
            _ => None,
        }
    }
}

/// A key, and the request to sign a certificate for it.
pub struct Request {
    /// The request.
    pub signing: CertificateSigningRequest,
    /// PEM.
    pub key: String,
}

fn failed(e: rcgen::Error) -> Error {
    Error::internal_msg("no certificate could be asked for").with_cause(e)
}

impl Request {
    /// A new key for `host`. An RSA one takes a while.
    ///
    /// # Errors
    /// When the system gives no randomness.
    pub fn of(host: &str, is_rsa: bool) -> Result<Self> {
        let key = if is_rsa {
            KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048)
        } else {
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        };
        let key = key.map_err(failed)?;
        let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(failed)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        // A common name has at most 64 characters; the other name counts.
        if host.len() <= 64 {
            params.distinguished_name.push(DnType::CommonName, host);
        }
        Ok(Self { signing: params.serialize_request(&key).map_err(failed)?, key: key.serialize_pem() })
    }
}
