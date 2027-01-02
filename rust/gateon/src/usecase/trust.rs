// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Mutual TLS to services: the gateway and the instances of a service show
//! each other certificates that the gateway's own authority signed.

use std::sync::atomic::Ordering;

use beerus::{Code, Error, Result};
use gateon_proto::v1;

use super::control::Control;
use super::files::Files;
use crate::config::seal;
use crate::data::{InstanceCertificate, MOST_LISTED, ManagedCertificate, ServiceCa, Trust, ZONES};
use crate::domain::audit::{now, written};
use crate::domain::fail::{NOT_READY, invalid};
use crate::domain::secret::Seal;
use crate::domain::service::usual;
use crate::domain::target::Target;
use crate::domain::trust::{self, Authority, CLIENT_LASTS, LIST_LASTS, host_of};

const SECOND: i64 = 1_000_000;
/// The certificate the gateway presents to services.
const GATEWAY: &str = "gateon-service-client";
/// Where the files are, under the data directory.
pub(super) const MANAGED: &str = "certs/managed";
const TRUST: &str = "certs/service-trust";
const ZONES_FILE: &str = "origin-pull-ca.crt";
/// The list is replaced when it has this long to go: a gateway that was down
/// for days comes back before services are refused.
const LIST_RENEWED: i64 = 4 * 86_400;

fn time(seconds: i64) -> String {
    if seconds == 0 { String::new() } else { written(seconds.saturating_mul(SECOND)) }
}

pub(super) fn seconds() -> i64 {
    now() / SECOND
}

fn shown(held: &InstanceCertificate) -> v1::ServiceInstanceCertificate {
    v1::ServiceInstanceCertificate {
        serial: held.serial.clone(),
        service_id: held.service_id.clone(),
        instance: held.instance.clone(),
        fingerprint: held.fingerprint.clone(),
        not_after: time(held.not_after),
        issued_at: time(held.issued_at),
        issued_by: held.issued_by.clone(),
        revoked_at: time(held.revoked_at),
    }
}

fn page(page: i32, size: i32) -> (u32, u32) {
    let size = u32::try_from(size).ok().filter(|s| (1..=MOST_LISTED).contains(s)).unwrap_or(MOST_LISTED);
    (u32::try_from(page).unwrap_or(0), size)
}

fn number(n: impl TryInto<i32>) -> i32 {
    n.try_into().unwrap_or(i32::MAX)
}

fn authority(seal: &Seal, held: &ServiceCa) -> Result<Authority> {
    let key = seal.open(&held.key_pem).map_err(|_| {
        Error::new(
            *NOT_READY,
            "the key of the gateway's certificate authority does not decrypt: is GATEON_ENCRYPTION_KEY the key it was written with?",
        )
    })?;
    Authority::read(&held.cert_pem, &key)
}

/// A new list, in the authority's row.
fn listed(seal: &Seal, held: &ServiceCa, revoked: &[InstanceCertificate], now: i64) -> Result<ServiceCa> {
    let crl_number = held.crl_number + 1;
    let revoked: Vec<(&str, i64)> = revoked.iter().map(|c| (c.serial.as_str(), c.revoked_at)).collect();
    let crl_pem = authority(seal, held)?.sign_list(crl_number, &revoked, now)?;
    Ok(ServiceCa { crl_pem, crl_number, crl_next_update: now + LIST_LASTS, ..held.clone() })
}

/// What a service presents once mutual TLS is on.
fn present(tls: &mut v1::TlsClientConfig) {
    tls.enabled = true;
    tls.skip_verify = false;
    (tls.cert_file, tls.key_file) = (format!("{MANAGED}/{GATEWAY}.crt"), format!("{MANAGED}/{GATEWAY}.key"));
    (tls.ca_file, tls.crl_file) = (format!("{TRUST}/ca.crt"), format!("{TRUST}/ca.crl"));
    tls.cert_selection_strategy = v1::TlsClientCertSelectionStrategy::Static;
}

fn is_presented(service: &v1::Service) -> bool {
    let mut wanted = v1::TlsClientConfig::default();
    present(&mut wanted);
    service
        .tls_client_config
        .as_ref()
        .is_some_and(|tls| tls.enabled && tls.cert_file == wanted.cert_file && tls.key_file == wanted.key_file)
}

/// The same target over TLS.
fn secure(target: &mut v1::Target) {
    for (plain, secure) in [("http", "https"), ("h2c", "h2")] {
        if let Some((scheme, rest)) = target.url.trim().split_once("://")
            && scheme.eq_ignore_ascii_case(plain)
        {
            target.url = format!("{secure}://{rest}");
        }
        if target.protocol.eq_ignore_ascii_case(plain) {
            target.protocol = secure.into();
        }
    }
}

impl Control {
    pub(super) fn trust(&self) -> Result<Trust> {
        self.database().map(Trust::new)
    }

    /// What keys are encrypted with. Without it there is no authority: its
    /// key would lie in the clear.
    pub(super) fn trust_seal(&self) -> Result<Seal> {
        let key = self.env().encryption_key.as_deref();
        seal(key.ok_or_else(|| {
            Error::new(
                *NOT_READY,
                "mutual TLS to services needs GATEON_ENCRYPTION_KEY, to encrypt the key of the gateway's certificate authority",
            )
        })?)
    }

    /// The service, when it can have mutual TLS.
    fn trusting(&self, id: &str) -> Result<v1::Service> {
        if id.is_empty() {
            return Err(invalid("a service is required"));
        }
        let held = self.objects.all::<v1::Service>().get(id).cloned();
        let held = held.ok_or_else(|| Error::new(Code::NOT_FOUND, format!("there is no service {id:?}")))?;
        if usual(&held)?.is_stream() {
            let kind = &held.backend_type;
            return Err(invalid(format!("a {kind} service passes bytes on: there is no TLS to its backends to add this to")));
        }
        Ok(v1::Service::clone(&held))
    }

    /// The authority, made when there is none.
    fn certifier(&self, trust: &Trust, seal: &Seal) -> Result<ServiceCa> {
        if let Some(held) = trust.authority()? {
            return Ok(held);
        }
        let now = seconds();
        let (cert_pem, key) = trust::found("Gateon service CA", now)?;
        let new = ServiceCa { cert_pem, key_pem: seal.close(&key)?, ..ServiceCa::default() };
        trust.found(listed(seal, &new, &[], now)?)
    }

    /// Writes what is not there yet, and then has it read: what belongs
    /// together is given together.
    pub(super) fn keep_if_new(&self, dir: &str, all: &[(&str, &str)]) -> Result<()> {
        let files = Files::of(self.env());
        let mut is_any_new = false;
        for (name, content) in all {
            if !files.read(name, &format!("{dir}/{name}")).is_ok_and(|held| held == content.as_bytes()) {
                files.keep(dir, name, content.as_bytes())?;
                is_any_new = true;
            }
        }
        if is_any_new {
            self.written.fetch_add(1, Ordering::Release);
            self.objects.touch();
        }
        Ok(())
    }

    /// The authority that signs for zones.
    ///
    /// # Errors
    /// When there is none.
    pub(super) fn zone_authority(&self) -> Result<Authority> {
        let none = || Error::new(*NOT_READY, "the gateway has no certificate authority for zones yet");
        authority(&self.trust_seal()?, &self.trust()?.authority_for(ZONES)?.ok_or_else(none)?)
    }

    /// That one, made when there is none. Answers the file its certificate
    /// is in.
    ///
    /// # Errors
    /// Without a key to encrypt its own with.
    pub(super) fn found_zone_authority(&self) -> Result<String> {
        let (trust, seal) = (self.trust()?, self.trust_seal()?);
        let held = if let Some(held) = trust.authority_for(ZONES)? {
            held
        } else {
            let (cert_pem, key) = trust::found("Gateon Cloudflare origin-pull CA", seconds())?;
            trust.found(ServiceCa { id: ZONES.into(), cert_pem, key_pem: seal.close(&key)?, ..ServiceCa::default() })?
        };
        authority(&seal, &held)?;
        self.keep_if_new(TRUST, &[(ZONES_FILE, &held.cert_pem)])?;
        Ok(format!("{TRUST}/{ZONES_FILE}"))
    }

    /// Writes the authority's certificate and list where connections read
    /// them.
    fn keep_trust(&self, held: &ServiceCa) -> Result<()> {
        self.keep_if_new(TRUST, &[("ca.crt", &held.cert_pem), ("ca.crl", &held.crl_pem)])
    }

    /// Renews the gateway's own certificate when it is time, and writes it
    /// where connections read it.
    fn keep_gateway(&self, trust: &Trust, seal: &Seal) -> Result<()> {
        let now = seconds();
        let held = trust.renewed(GATEWAY, now, &|held| {
            let issued = authority(seal, held)?.sign_gateway(now)?;
            Ok(ManagedCertificate {
                hosts: "gateon service client".into(),
                issuer: "gateon_service_client".into(),
                key_type: "ecdsa-p256".into(),
                cert_pem: issued.certificate,
                key_pem: seal.close(&issued.key)?,
                not_after: issued.ends_at,
                renew_after: issued.ends_at - CLIENT_LASTS / 3,
                ..ManagedCertificate::default()
            })
        })?;
        let key = seal.open(&held.key_pem)?;
        self.keep_if_new(MANAGED, &[(&format!("{GATEWAY}.key"), &key), (&format!("{GATEWAY}.crt"), &held.cert_pem)])
    }

    /// Turns showing the gateway's certificate to a service on or off.
    /// Turned off, its instances are still checked.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`]; [`Code::INVALID`] for a service that cannot have
    /// it; [`NOT_READY`] without a key to encrypt with.
    pub fn set_mutual_tls(
        &self,
        asked: &v1::SetServiceMutualTLSRequest,
        is_admin: bool,
    ) -> Result<v1::SetServiceMutualTLSResponse> {
        let held = self.trusting(&asked.service_id)?;
        if !asked.enabled {
            let service = self.edit_object(&held.id, is_admin, |service: &mut v1::Service| {
                if is_presented(service)
                    && let Some(tls) = &mut service.tls_client_config
                {
                    tls.cert_file.clear();
                    tls.key_file.clear();
                }
                Ok(())
            })?;
            return Ok(v1::SetServiceMutualTLSResponse { service: Some(service), ca_certificate_pem: String::new() });
        }
        let (trust, seal) = (self.trust()?, self.trust_seal()?);
        let certifier = self.certifier(&trust, &seal)?;
        self.keep_trust(&certifier)?;
        self.keep_gateway(&trust, &seal)?;
        let service = self.edit_object(&held.id, is_admin, |service: &mut v1::Service| {
            let tls = service.tls_client_config.get_or_insert_default();
            if !tls.cert_identities.is_empty() {
                return Err(invalid(
                    "this service chooses its client certificate by host or header; remove those identities first",
                ));
            }
            present(tls);
            service.weighted_targets.iter_mut().for_each(secure);
            Ok(())
        })?;
        Ok(v1::SetServiceMutualTLSResponse { service: Some(service), ca_certificate_pem: certifier.cert_pem })
    }

    /// Signs a certificate for one of a service's instances. Its key is in
    /// the answer and nowhere else.
    ///
    /// # Errors
    /// As [`Control::set_mutual_tls`]; [`Code::INVALID`] for an instance that
    /// is none of the service's targets.
    pub fn issue_instance(
        &self,
        asked: &v1::IssueServiceInstanceCertificateRequest,
        by: &str,
    ) -> Result<v1::IssueServiceInstanceCertificateResponse> {
        let service = self.trusting(&asked.service_id)?;
        let kind = usual(&service)?;
        let targets = service.weighted_targets.iter().filter_map(|t| Target::parse(&t.url, kind).ok());
        let mut hosts = targets.filter_map(|target| host_of(&target.host));
        let host = host_of(&asked.instance).filter(|host| hosts.any(|target| target == *host));
        let host = host.ok_or_else(|| invalid(format!("{:?} is not one of this service's targets", asked.instance)))?;
        let (trust, seal) = (self.trust()?, self.trust_seal()?);
        let certifier = self.certifier(&trust, &seal)?;
        let now = seconds();
        let issued = authority(&seal, &certifier)?.sign_instance(&host, now)?;
        let mut new = InstanceCertificate {
            serial: issued.serial,
            service_id: service.id,
            instance: host,
            fingerprint: issued.fingerprint,
            not_after: issued.ends_at,
            issued_at: now,
            issued_by: by.to_owned(),
            revoked_at: 0,
        };
        trust.add(&mut new)?;
        self.keep_trust(&certifier)?;
        Ok(v1::IssueServiceInstanceCertificateResponse {
            certificate: Some(shown(&new)),
            certificate_pem: issued.certificate,
            private_key_pem: issued.key,
            ca_certificate_pem: certifier.cert_pem,
        })
    }

    /// Revokes one: the gateway refuses the instance that shows it.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`].
    pub fn revoke_instance(&self, asked: &v1::RevokeServiceInstanceCertificateRequest) -> Result<v1::ServiceInstanceCertificate> {
        let service = self.trusting(&asked.service_id)?;
        let trust = self.trust()?;
        let missing = || Error::new(Code::NOT_FOUND, format!("service {:?} has no certificate {:?}", service.id, asked.serial));
        trust.authority()?.ok_or_else(missing)?;
        let (seal, now) = (self.trust_seal()?, seconds());
        let revoked = trust.revoke(&service.id, &asked.serial, now, &|held, revoked| listed(&seal, held, revoked, now))?;
        if let Some(held) = trust.authority()? {
            self.keep_trust(&held)?;
        }
        Ok(shown(&revoked))
    }

    /// What a service's instances were given, and whether it has mutual TLS.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`].
    pub fn instance_certificates(
        &self,
        asked: &v1::ListServiceInstanceCertificatesRequest,
    ) -> Result<v1::ListServiceInstanceCertificatesResponse> {
        let service = self.trusting(&asked.service_id)?;
        let (trust, (page, size)) = (self.trust()?, page(asked.page, asked.page_size));
        let (found, total) = trust.issued(&service.id, page, size)?;
        Ok(v1::ListServiceInstanceCertificatesResponse {
            certificates: found.iter().map(shown).collect(),
            total_count: number(total),
            page: number(page),
            page_size: number(size),
            mutual_tls: is_presented(&service),
            ca_certificate_pem: trust.authority()?.map(|held| held.cert_pem).unwrap_or_default(),
        })
    }

    /// The certificates the gateway renews itself.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn managed_certificates(
        &self,
        asked: &v1::ListManagedCertificatesRequest,
    ) -> Result<v1::ListManagedCertificatesResponse> {
        let (page, size) = page(asked.page, asked.page_size);
        let (found, total) = self.trust()?.all_managed(page, size)?;
        let shown = |held: &ManagedCertificate| v1::ManagedCertificate {
            id: held.id.clone(),
            hosts: held.hosts.split(',').map(str::to_owned).collect(),
            issuer: held.issuer.clone(),
            key_type: held.key_type.clone(),
            not_after: time(held.not_after),
            renew_after: time(held.renew_after),
            last_error: held.last_error.clone(),
            last_attempt_at: time(held.last_attempt_at),
            certificate_id: format!("managed-{}", held.id),
        };
        let certificates = found.iter().map(shown).collect();
        Ok(v1::ListManagedCertificatesResponse {
            certificates,
            total_count: number(total),
            page: number(page),
            page_size: number(size),
        })
    }

    /// Renews what is due, and writes what another gateway renewed. It makes
    /// no authority where there is none.
    ///
    /// # Errors
    /// When something could not be renewed: it is tried again next time.
    pub fn tend_trust(&self) -> Result<()> {
        let trust = self.trust()?;
        if let Some(held) = trust.authority_for(ZONES)? {
            self.keep_if_new(TRUST, &[(ZONES_FILE, &held.cert_pem)])?;
        }
        self.keep_all_managed(&trust)?;
        if trust.authority()?.is_none() {
            return Ok(());
        }
        let (seal, now) = (self.trust_seal()?, seconds());
        trust.renew_list(now + LIST_RENEWED, now, &|held, revoked| listed(&seal, held, revoked, now))?;
        if let Some(held) = trust.authority()? {
            self.keep_trust(&held)?;
        }
        if trust.managed(GATEWAY)?.is_some() { self.keep_gateway(&trust, &seal) } else { Ok(()) }
    }
}
