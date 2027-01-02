// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Certificates: what is in a file, and whether what a listener is to
//! present will do.

use aws_lc_rs::digest::{SHA256, digest};
use beerus::{Error, Result};
use data_encoding::HEXLOWER;
use gateon_proto::v1;
use rustls::client::verify_server_name;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName};
use rustls::server::ParsedCertificate;
use rustls::sign::CertifiedKey;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;
use x509_parser::revocation_list::CertificateRevocationList;

use super::audit::{now, written};
use super::fail::invalid;

/// What a `ca_file` that is no file begins with.
pub const BUILT_IN: &str = "builtin:";
/// How long before its end a certificate is said to end.
const SOON: i64 = 90 * 86_400;
/// The least an RSA key may have.
const LEAST_BITS: usize = 2_048;

/// A certificate authority that comes with the gateway.
struct BuiltIn {
    name: &'static str,
    title: &'static str,
    usage: v1::BuiltinCertificateAuthorityUse,
    /// SHA-256 of the certificate its owner publishes.
    fingerprint: &'static str,
    caveat: &'static str,
    pem: &'static [u8],
}

const BUILT_INS: [BuiltIn; 3] = [
    BuiltIn {
        name: "cloudflare-origin-ca-rsa",
        title: "Cloudflare Origin CA (RSA)",
        usage: v1::BuiltinCertificateAuthorityUse::ServerChain,
        fingerprint: "d3c7e85c91707fc0a12abc5d88266747aa4fa8e7b162f633ffb3c9d989947620",
        caveat: "",
        pem: include_bytes!("authorities/cloudflare-origin-ca-rsa.pem"),
    },
    BuiltIn {
        name: "cloudflare-origin-ca-ecc",
        title: "Cloudflare Origin CA (ECC)",
        usage: v1::BuiltinCertificateAuthorityUse::ServerChain,
        fingerprint: "aa63697a22764b67b2134ce14cb5690ea336940b93986113f49545917832d80d",
        caveat: "",
        pem: include_bytes!("authorities/cloudflare-origin-ca-ecc.pem"),
    },
    BuiltIn {
        name: "cloudflare-origin-pull-ca",
        title: "Cloudflare Authenticated Origin Pulls CA (shared by every Cloudflare account)",
        usage: v1::BuiltinCertificateAuthorityUse::ClientCa,
        fingerprint: "9a1ac2b4be15f9f27eee20a734cba4e9898f61001b3bd7c84b69b56a3e25a2b9",
        caveat: "Shared by every Cloudflare account: it proves a connection came through Cloudflare, not through your zone. \
                 Anyone can point a zone of their own at this origin and pass. Use a per-zone origin-pull certificate, or \
                 restrict the routes with Host().",
        pem: include_bytes!("authorities/cloudflare-origin-pull-ca.pem"),
    },
];

/// The PEM of a built-in authority, when `name` is a reference to one.
///
/// # Errors
/// For a reference to none: it is never taken for a file.
pub fn built_in(name: &str) -> Result<Option<&'static [u8]>> {
    let Some(wanted) = name.strip_prefix(BUILT_IN) else { return Ok(None) };
    let found = BUILT_INS.iter().find(|b| b.name == wanted);
    found.map(|b| Some(b.pem)).ok_or_else(|| invalid(format!("there is no built-in certificate authority {name:?}")))
}

/// SHA-256 in hexadecimal.
pub fn fingerprint(bytes: &[u8]) -> String {
    HEXLOWER.encode(digest(&SHA256, bytes).as_ref())
}

fn parsed<'a>(der: &'a CertificateDer<'_>) -> Result<X509Certificate<'a>> {
    X509Certificate::from_der(der).map(|(_, c)| c).map_err(|_| invalid("this is no certificate that can be read"))
}

/// The certificates in a PEM file, at least one.
///
/// # Errors
/// When there is none, or one cannot be read.
pub fn chain(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let found: std::result::Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem).collect();
    let found = found.map_err(|e| invalid(format!("this is not a PEM file of certificates: {e}")))?;
    if found.is_empty() {
        return Err(invalid("there is no certificate in it"));
    }
    found.iter().try_for_each(|der| parsed(der).map(drop))?;
    Ok(found)
}

/// The private key in a PEM file.
///
/// # Errors
/// When there is none that TLS can use.
pub fn key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    let key = PrivateKeyDer::from_pem_slice(pem).map_err(|e| invalid(format!("there is no private key in it: {e}")))?;
    any_supported_type(&key).map_err(|e| invalid(format!("the private key cannot be used: {e}")))?;
    Ok(key)
}

/// A certificate and its key, as a listener presents them.
///
/// # Errors
/// When either cannot be read, or they are not of one pair.
pub fn pair(certificates: &[u8], private: &[u8]) -> Result<CertifiedKey> {
    let (chain, key) = (chain(certificates)?, key(private)?);
    let key = any_supported_type(&key).map_err(|e| invalid(format!("the private key cannot be used: {e}")))?;
    let pair = CertifiedKey::new(chain, key);
    pair.keys_match().map_err(|_| invalid("the private key is not the certificate's"))?;
    Ok(pair)
}

/// Whether a certificate is for the host `name`.
pub fn is_for(certificate: &CertificateDer<'_>, name: &str) -> bool {
    let (Ok(read), Ok(name)) = (ParsedCertificate::try_from(certificate), ServerName::try_from(name)) else { return false };
    verify_server_name(&read, &name).is_ok()
}

/// A revocation list, PEM or DER. What it says is for the connections that
/// are checked against it.
///
/// # Errors
/// When it is none.
pub fn revocations(list: &[u8]) -> Result<CertificateRevocationListDer<'static>> {
    let refused = || invalid("this is no revocation list that can be read");
    let der = match CertificateRevocationListDer::from_pem_slice(list) {
        Ok(der) => der,
        Err(_) => CertificateRevocationListDer::from(list.to_vec()),
    };
    let is_whole = CertificateRevocationList::from_der(&der).is_ok_and(|(rest, _)| rest.is_empty());
    if is_whole { Ok(der) } else { Err(refused()) }
}

/// The name a certificate is for, as a file can be called.
pub fn stem(pem: &[u8]) -> Option<String> {
    let chain = chain(pem).ok()?;
    let certificate = parsed(chain.first()?).ok()?;
    let common = certificate.subject().iter_common_name().find_map(|n| n.as_str().ok()).map(str::to_owned);
    let alternative = || {
        let names = certificate.subject_alternative_name().ok()??;
        names.value.general_names.iter().find_map(|name| match name {
            x509_parser::extensions::GeneralName::DNSName(name) => Some((*name).to_owned()),
            _ => None,
        })
    };
    let name = common.filter(|n| !n.is_empty()).or_else(alternative)?;
    let safe: String = name.chars().take(100).map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
    let safe = safe.trim_matches('_');
    (!safe.is_empty()).then(|| safe.to_owned())
}

fn algorithm(certificate: &X509Certificate<'_>) -> &'static str {
    match certificate.public_key().parsed() {
        Ok(PublicKey::RSA(_)) => "RSA",
        Ok(PublicKey::EC(_)) => "ECDSA",
        _ if certificate.public_key().algorithm.algorithm.to_id_string() == "1.3.101.112" => "Ed25519",
        _ => "unknown",
    }
}

fn seconds_left(certificate: &X509Certificate<'_>) -> i64 {
    certificate.validity().not_after.timestamp() - now() / 1_000_000
}

fn end(certificate: &X509Certificate<'_>) -> String {
    written(certificate.validity().not_after.timestamp().saturating_mul(1_000_000))
}

/// Whose the first certificate of a file is, and when it ends, in seconds.
pub fn expiry(pem: &[u8]) -> Option<(String, i64)> {
    let chain = chain(pem).ok()?;
    let leaf = parsed(chain.first()?).ok()?;
    let name = leaf.subject().iter_common_name().next().and_then(|name| name.as_str().ok()).unwrap_or_default();
    Some((name.to_owned(), leaf.validity().not_after.timestamp()))
}

/// What there is to say of a certificate that loads. `authority` is the PEM
/// of its `ca_file`, when it has one.
///
/// # Errors
/// When `pair` holds no certificate, or `authority` none that can be read.
pub fn judge(pair: &CertifiedKey, authority: Option<&[u8]>) -> Result<v1::CertificateValidation> {
    let leaf = parsed(pair.cert.first().ok_or_else(|| invalid("there is no certificate in it"))?)?;
    let mut told = v1::CertificateValidation { valid: true, ..v1::CertificateValidation::default() };
    let left = seconds_left(&leaf);
    if left < 0 {
        told.valid = false;
        told.warnings.push(format!("The certificate expired on {}: no client accepts it.", end(&leaf)));
    } else if left < SOON / 3 {
        told.warnings.push(format!("The certificate expires on {}.", end(&leaf)));
    }
    if leaf.validity().not_before.timestamp() > now() / 1_000_000 {
        told.valid = false;
        told.warnings.push("The certificate is not valid yet: check this host's clock.".into());
    }
    if let Ok(PublicKey::RSA(key)) = leaf.public_key().parsed()
        && key.key_size() < LEAST_BITS
    {
        told.warnings.push(format!("Its RSA key has {} bits; clients ask for at least {LEAST_BITS}.", key.key_size()));
    }
    // ecdsa-with-SHA1 and sha1WithRSAEncryption.
    if ["1.2.840.10045.4.1", "1.2.840.113549.1.1.5"].contains(&leaf.signature_algorithm.algorithm.to_id_string().as_str()) {
        told.warnings.push("It is signed with SHA-1, which clients no longer accept.".into());
    }
    if let Some(authority) = authority {
        weigh(&leaf, pair, authority, &mut told)?;
    }
    let family = algorithm(&leaf);
    if ["RSA", "ECDSA"].contains(&family) {
        let suites = ["AES_128_GCM_SHA256", "AES_256_GCM_SHA384", "CHACHA20_POLY1305_SHA256"];
        told.recommended_ciphers = suites.iter().map(|suite| format!("TLS_ECDHE_{family}_WITH_{suite}")).collect();
    }
    Ok(told)
}

/// Whether the authority is the one that issued the last of the chain.
fn weigh(leaf: &X509Certificate<'_>, pair: &CertifiedKey, authority: &[u8], told: &mut v1::CertificateValidation) -> Result<()> {
    let authorities = chain(authority)?;
    let mut issuers = vec![leaf.issuer().to_string()];
    for der in pair.cert.iter().skip(1) {
        issuers.push(parsed(der)?.issuer().to_string());
    }
    let mut is_issuer_there = false;
    for der in &authorities {
        let one = parsed(der)?;
        is_issuer_there |= issuers.contains(&one.subject().to_string());
        let left = seconds_left(&one);
        if left < SOON {
            let verb = if left < 0 { "expired" } else { "expires" };
            told.warnings.push(format!("The certificate authority {} {verb} on {}.", one.subject(), end(&one)));
        }
    }
    if !is_issuer_there {
        told.warnings.push(format!(
            "The CA file does not have the certificate of its issuer, {}: clients that lack it will refuse the connection.",
            leaf.issuer()
        ));
    }
    Ok(())
}

/// The authorities that come with the gateway.
///
/// # Errors
/// When one is not what its owner published: then none is offered.
pub fn built_ins() -> Result<Vec<v1::BuiltinCertificateAuthority>> {
    let describe = |known: &BuiltIn| {
        let chain = chain(known.pem)?;
        let [der] = chain.as_slice() else {
            return Err(Error::internal_msg(format!("the built-in {} is not one certificate", known.name)));
        };
        if fingerprint(der) != known.fingerprint {
            return Err(Error::internal_msg(format!("the built-in {} is not what was published", known.name)));
        }
        let certificate = parsed(der)?;
        let left = seconds_left(&certificate);
        Ok(v1::BuiltinCertificateAuthority {
            r#ref: format!("{BUILT_IN}{}", known.name),
            name: known.title.into(),
            r#use: known.usage,
            key_algorithm: algorithm(&certificate).into(),
            subject: certificate.subject().to_string(),
            not_after: end(&certificate),
            sha256_fingerprint: known.fingerprint.into(),
            expired: left < 0,
            expiring_soon: left < SOON,
            caveat: known.caveat.into(),
        })
    };
    BUILT_INS.iter().map(describe).collect()
}
