// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The gateway's own certificate authority, by which it and its services
//! know each other.
//!
//! It is good for nothing else, and that is in the certificates themselves:
//! it may sign no other authority, only what clients and servers present;
//! the gateway's certificate is a client's and an instance's a server's, so
//! a key taken from an instance cannot call another one as the gateway.

use std::net::IpAddr;

use beerus::{Error, Result};
use data_encoding::HEXLOWER;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, RevokedCertParams, SanType,
    SerialNumber,
};
use time::OffsetDateTime;

use super::certificate;
use super::fail::invalid;
use super::secret;
use super::target::split;

const DAY: i64 = 86_400;
/// It outlives every certificate it signs.
const AUTHORITY_LASTS: i64 = 3_650 * DAY;
/// Short, for the gateway renews it.
pub const CLIENT_LASTS: i64 = 30 * DAY;
/// A year, for a person puts it in place.
const INSTANCE_LASTS: i64 = 365 * DAY;
/// A year: the gateway renews it.
const ZONE_LASTS: i64 = 365 * DAY;
/// Who checks against a list refuses everybody once it is older.
pub const LIST_LASTS: i64 = 7 * DAY;
/// The clocks of two hosts differ.
const SKEW: i64 = 300;
/// The name the gateway's certificate gives it, by which an instance tells
/// it from others the authority signed for.
const GATEWAY: &str = "urn:gateon:service-client";

/// A certificate authority that can sign.
#[derive(Debug)]
pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
}

/// A certificate as it was signed, and its key. Times are Unix seconds.
#[derive(Clone)]
pub struct Issued {
    /// PEM.
    pub certificate: String,
    /// PEM, and the only copy.
    pub key: String,
    /// Hexadecimal.
    pub serial: String,
    /// SHA-256 of the certificate.
    pub fingerprint: String,
    /// When it ends.
    pub ends_at: i64,
}

fn failed(e: rcgen::Error) -> Error {
    Error::internal_msg("the gateway's certificate authority could not sign").with_cause(e)
}

fn time(seconds: i64) -> Result<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(seconds).map_err(Error::internal)
}

/// 126 random bits under a set one, so that it is positive and always as
/// long.
fn serial() -> Result<[u8; 16]> {
    let mut serial: [u8; 16] = secret::random()?;
    let [first, ..] = &mut serial;
    *first = (*first & 0x3f) | 0x40;
    Ok(serial)
}

/// Makes an authority called `name`: its certificate and its key.
///
/// # Errors
/// When the system gives no randomness.
pub fn found(name: &str, now: i64) -> Result<(String, String)> {
    let (key, serial) = (KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(failed)?, serial()?);
    let mut params = CertificateParams::default();
    // Two gateways' authorities are told apart in an instance's log.
    let mark: String = HEXLOWER.encode(&serial).chars().take(8).collect();
    params.distinguished_name.push(DnType::OrganizationName, "Gateon");
    params.distinguished_name.push(DnType::CommonName, format!("{name} {mark}"));
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    (params.not_before, params.not_after) = (time(now - SKEW)?, time(now + AUTHORITY_LASTS)?);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    let certificate = params.self_signed(&key).map_err(failed)?;
    Ok((certificate.pem(), key.serialize_pem()))
}

/// The host of an instance written as `host`, `host:port`, `[v6]:port` or a
/// bare IPv6 address.
pub fn host_of(instance: &str) -> Option<String> {
    let instance = instance.trim();
    if let Ok(ip) = instance.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    split(instance).map(|(host, _)| host.to_ascii_lowercase()).filter(|host| !host.is_empty())
}

fn is_host_name(name: &str) -> bool {
    name.split('.').all(|label| (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-'))
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

impl Authority {
    /// The authority [`found`] made.
    ///
    /// # Errors
    /// When the two are not its certificate and key.
    pub fn read(certificate: &str, key: &str) -> Result<Self> {
        certificate::pair(certificate.as_bytes(), key.as_bytes())?;
        let key = KeyPair::from_pem(key).map_err(failed)?;
        Ok(Self { issuer: Issuer::from_ca_cert_pem(certificate, key).map_err(failed)? })
    }

    /// Signs the certificate the gateway presents to services.
    ///
    /// # Errors
    /// When the system gives no randomness.
    pub fn sign_gateway(&self, now: i64) -> Result<Issued> {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, "gateon");
        params.subject_alt_names = vec![SanType::URI(GATEWAY.try_into().map_err(failed)?)];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        self.sign(params, now, CLIENT_LASTS)
    }

    /// Signs the certificate that Cloudflare shows the origins of a zone.
    ///
    /// # Errors
    /// When the system gives no randomness.
    pub fn sign_zone(&self, zone: &str, now: i64) -> Result<Issued> {
        let mut params = CertificateParams::default();
        // A common name has at most 64 characters.
        params.distinguished_name.push(DnType::CommonName, zone.chars().take(64).collect::<String>());
        params.subject_alt_names = vec![SanType::DnsName(zone.try_into().map_err(failed)?)];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        self.sign(params, now, ZONE_LASTS)
    }

    /// Signs the certificate one instance of a service presents.
    ///
    /// # Errors
    /// [`Code::INVALID`](beerus::Code::INVALID) when `host` is neither an
    /// address nor a name.
    pub fn sign_instance(&self, host: &str, now: i64) -> Result<Issued> {
        let name = match host.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) if is_host_name(host) => SanType::DnsName(host.try_into().map_err(failed)?),
            Err(_) => return Err(invalid(format!("instance {host:?} is neither an IP address nor a host name"))),
        };
        let mut params = CertificateParams::default();
        // A common name has at most 64 characters; the name that counts is
        // the other one.
        if host.len() <= 64 {
            params.distinguished_name.push(DnType::CommonName, host);
        }
        params.subject_alt_names = vec![name];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        self.sign(params, now, INSTANCE_LASTS)
    }

    fn sign(&self, mut params: CertificateParams, now: i64, lasts: i64) -> Result<Issued> {
        let (key, serial) = (KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(failed)?, serial()?);
        let ends_at = now + lasts;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        (params.not_before, params.not_after) = (time(now - SKEW)?, time(ends_at)?);
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.use_authority_key_identifier_extension = true;
        let certificate = params.signed_by(&key, &self.issuer).map_err(failed)?;
        Ok(Issued {
            fingerprint: certificate::fingerprint(certificate.der()),
            certificate: certificate.pem(),
            key: key.serialize_pem(),
            serial: HEXLOWER.encode(&serial),
            ends_at,
        })
    }

    /// Signs the list of what is revoked: serials and when. Its number is to
    /// be larger than the one before.
    ///
    /// # Errors
    /// When a serial is not hexadecimal.
    pub fn sign_list(&self, number: i64, revoked: &[(&str, i64)], now: i64) -> Result<String> {
        let revoked = revoked.iter().map(|(serial, at)| {
            let serial = HEXLOWER.decode(serial.as_bytes()).map_err(Error::internal)?;
            let (serial_number, revocation_time) = (SerialNumber::from(serial), time(*at)?);
            Ok(RevokedCertParams { serial_number, revocation_time, reason_code: None, invalidity_date: None })
        });
        let params = CertificateRevocationListParams {
            this_update: time(now - SKEW)?,
            next_update: time(now + LIST_LASTS)?,
            crl_number: SerialNumber::from(number.unsigned_abs()),
            issuing_distribution_point: None,
            revoked_certs: revoked.collect::<Result<_>>()?,
            key_identifier_method: KeyIdMethod::Sha256,
        };
        params.signed_by(&self.issuer).and_then(|list| list.pem()).map_err(failed)
    }
}
