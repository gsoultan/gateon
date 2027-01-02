// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether the gateway and an instance of a service know each other, over
//! real handshakes, and nobody else.

use std::fs;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use beerus::{Code, Error, Result};
use gateon_proto::v1;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

use super::Control;
use super::first_run_tests::env;
use super::object_tests::{service, started};
use crate::data::{Db, InstanceCertificate, ManagedCertificate, ServiceCa, Trust};
use crate::domain::fail::NOT_READY;
use crate::scratch;

fn furnished(dir: &scratch::Dir) -> Result<Arc<Control>> {
    started(dir)?;
    let mut env = env(dir.path())?;
    env.encryption_key = Some("fedcba9876543210fedcba9876543210".into());
    let control = Control::open(env)?;
    control.save_object(service("app", "http://10.0.0.7:8080"), true)?;
    control.save_object(service("other", "h2c://other.internal"), true)?;
    let stream = v1::Service { backend_type: "tcp".into(), ..service("mail", "10.0.0.8:25") };
    control.save_object(stream, true)?;
    Ok(control)
}

fn turn(control: &Control, id: &str, enabled: bool) -> Result<v1::SetServiceMutualTLSResponse> {
    control.set_mutual_tls(&v1::SetServiceMutualTLSRequest { service_id: id.into(), enabled }, false)
}

fn issue(control: &Control, id: &str, instance: &str) -> Result<v1::IssueServiceInstanceCertificateResponse> {
    let asked = v1::IssueServiceInstanceCertificateRequest { service_id: id.into(), instance: instance.into() };
    control.issue_instance(&asked, "olga")
}

fn chain(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_slice_iter(pem).collect::<std::result::Result<_, _>>().map_err(Error::internal)
}

fn roots(pem: &[u8]) -> Result<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    chain(pem)?.into_iter().try_for_each(|c| roots.add(c)).map_err(Error::internal)?;
    Ok(Arc::new(roots))
}

/// Shakes hands with an instance as the service says, and answers whether
/// both sides were content.
fn shake(
    dir: &scratch::Dir,
    service: &v1::Service,
    given: &v1::IssueServiceInstanceCertificateResponse,
    host: &str,
) -> Result<()> {
    let tls = service.tls_client_config.clone().unwrap_or_default();
    let read = |name: &str| fs::read(dir.path().join(name));
    let provider = Arc::new(default_provider());
    let list = CertificateRevocationListDer::from_pem_slice(&read(&tls.crl_file)?).map_err(Error::internal)?;
    let verifier = WebPkiServerVerifier::builder_with_provider(roots(&read(&tls.ca_file)?)?, provider.clone())
        .with_crls([list])
        .enforce_revocation_expiration()
        .build()
        .map_err(Error::internal)?;
    let client = ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions();
    let client = client.map_err(Error::internal)?.with_webpki_verifier(verifier);
    let client = if tls.cert_file.is_empty() {
        client.with_no_client_auth()
    } else {
        let key = PrivateKeyDer::from_pem_slice(&read(&tls.key_file)?).map_err(Error::internal)?;
        client.with_client_auth_cert(chain(&read(&tls.cert_file)?)?, key).map_err(Error::internal)?
    };
    // The instance has nothing but what it was given.
    let clients = WebPkiClientVerifier::builder_with_provider(roots(given.ca_certificate_pem.as_bytes())?, provider.clone());
    let server = ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(Error::internal)?;
    let server = server.with_client_cert_verifier(clients.build().map_err(Error::internal)?);
    let key = PrivateKeyDer::from_pem_slice(given.private_key_pem.as_bytes()).map_err(Error::internal)?;
    let server = server.with_single_cert(chain(given.certificate_pem.as_bytes())?, key).map_err(Error::internal)?;

    let name = ServerName::try_from(host.to_owned()).map_err(Error::internal)?;
    let mut client = ClientConnection::new(Arc::new(client), name).map_err(Error::internal)?;
    let mut server = ServerConnection::new(Arc::new(server)).map_err(Error::internal)?;
    client.writer().write_all(b"hello")?;
    for _ in 0..4 {
        let mut wire = Vec::new();
        client.write_tls(&mut wire)?;
        server.read_tls(&mut wire.as_slice())?;
        server.process_new_packets().map_err(Error::internal)?;
        let mut wire = Vec::new();
        server.write_tls(&mut wire)?;
        client.read_tls(&mut wire.as_slice())?;
        client.process_new_packets().map_err(Error::internal)?;
    }
    let mut heard = [0; 5];
    server.reader().read_exact(&mut heard)?;
    assert_eq!(&heard, b"hello");
    Ok(())
}

#[test]
fn the_gateway_and_an_instance_know_each_other_and_nobody_else() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    let on = turn(&control, "app", true)?;
    let app = on.service.unwrap_or_default();
    assert!(app.weighted_targets.iter().all(|t| t.url == "https://10.0.0.7:8080"), "{:?}", app.weighted_targets);
    let given = issue(&control, "app", "10.0.0.7:8080")?;
    assert_eq!(given.ca_certificate_pem, on.ca_certificate_pem);
    shake(&dir, &app, &given, "10.0.0.7")?;

    assert!(shake(&dir, &app, &given, "10.0.0.9").is_err(), "it is the certificate of another instance");
    let stranger = scratch::Dir::new()?;
    let strange = furnished(&stranger)?;
    turn(&strange, "app", true)?;
    let forged = issue(&strange, "app", "10.0.0.7")?;
    let forged = v1::IssueServiceInstanceCertificateResponse { ca_certificate_pem: given.ca_certificate_pem.clone(), ..forged };
    assert!(shake(&dir, &app, &forged, "10.0.0.7").is_err(), "another gateway's authority signed it");

    // A key that was taken from an instance does not call others with it.
    let kept = dir.path().join("certs").join("taken.crt");
    fs::write(&kept, &given.certificate_pem)?;
    fs::write(kept.with_extension("key"), &given.private_key_pem)?;
    let mut thief = app.clone();
    if let Some(tls) = &mut thief.tls_client_config {
        (tls.cert_file, tls.key_file) = ("certs/taken.crt".into(), "certs/taken.key".into());
    }
    assert!(shake(&dir, &thief, &given, "10.0.0.7").is_err(), "an instance passed for the gateway");

    let off = turn(&control, "app", false)?.service.unwrap_or_default();
    assert!(shake(&dir, &off, &given, "10.0.0.7").is_err(), "the gateway still showed its certificate");

    let serial = given.certificate.as_ref().map(|c| c.serial.clone()).unwrap_or_default();
    let of = |id: &str| v1::RevokeServiceInstanceCertificateRequest { service_id: id.into(), serial: serial.clone() };
    assert!(control.revoke_instance(&of("other")).is_err_and(|e| e.code == Code::NOT_FOUND));
    let revoked = control.revoke_instance(&of("app"))?;
    assert!(!revoked.revoked_at.is_empty());
    assert!(shake(&dir, &app, &given, "10.0.0.7").is_err(), "it was revoked");
    assert_eq!(control.revoke_instance(&of("app"))?, revoked);
    shake(&dir, &app, &issue(&control, "app", "10.0.0.7")?, "10.0.0.7")
}

#[test]
fn only_what_can_have_it_gets_it() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    for (id, code) in [("", Code::INVALID), ("none", Code::NOT_FOUND), ("mail", Code::INVALID)] {
        assert!(turn(&control, id, true).is_err_and(|e| e.code == code), "{id:?}");
        assert!(issue(&control, id, "10.0.0.8").is_err_and(|e| e.code == code), "{id:?}");
    }
    for instance in ["", "10.0.0.8", "app.internal", "10.0.0.7.evil.example", "https://10.0.0.7"] {
        assert!(issue(&control, "app", instance).is_err_and(|e| e.code == Code::INVALID), "{instance:?}");
    }
    assert!(!dir.path().join("certs").exists(), "a refusal made an authority");
    assert_eq!(control.managed_certificates(&v1::ListManagedCertificatesRequest::default())?.total_count, 0);
    turn(&control, "other", true)?;
    issue(&control, "other", "OTHER.internal:443")?;
    let listed = control.instance_certificates(&v1::ListServiceInstanceCertificatesRequest {
        service_id: "other".into(),
        ..v1::ListServiceInstanceCertificatesRequest::default()
    })?;
    assert!(listed.mutual_tls && listed.total_count == 1 && listed.ca_certificate_pem.contains("BEGIN CERTIFICATE"));
    assert!(listed.certificates.iter().all(|c| c.instance == "other.internal" && c.issued_by == "olga"), "{listed:?}");
    let managed = control.managed_certificates(&v1::ListManagedCertificatesRequest::default())?;
    assert!(managed.certificates.iter().all(|c| c.id == "gateon-service-client") && managed.total_count == 1);
    Ok(())
}

#[test]
fn without_a_key_to_encrypt_with_there_is_no_authority() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    control.save_object(service("app", "http://10.0.0.7:8080"), true)?;
    assert!(turn(&control, "app", true).is_err_and(|e| e.code == *NOT_READY));
    assert!(control.objects.all::<v1::Service>().values().all(|s| s.tls_client_config.is_none()));
    Ok(())
}

#[test]
fn another_gateway_on_the_database_gets_the_same_files() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    control.tend_trust()?;
    assert!(!dir.path().join("certs").exists(), "nobody asked for an authority");
    turn(&control, "app", true)?;
    let files = [
        "managed/gateon-service-client.crt",
        "managed/gateon-service-client.key",
        "service-trust/ca.crt",
        "service-trust/ca.crl",
    ];
    let certs = dir.path().join("certs");
    let read = || files.iter().map(|f| fs::read(certs.join(f))).collect::<std::io::Result<Vec<_>>>();
    let before = read()?;
    fs::remove_dir_all(&certs)?;
    control.tend_trust()?;
    assert_eq!(read()?, before);
    // The keys are in the database, and not for reading.
    for name in ["gateon.db", "gateon.db-wal"] {
        let stored = fs::read(dir.path().join(name))?;
        assert!(!stored.windows(16).any(|w| w == b"BEGIN PRIVATE KE"), "{name}");
    }
    Ok(())
}

/// A list that names each serial, and counts how often it was signed.
fn sign(held: &ServiceCa, revoked: &[InstanceCertificate]) -> Result<ServiceCa> {
    let crl_pem = revoked.iter().map(|c| c.serial.as_str()).collect::<Vec<_>>().join(",");
    Ok(ServiceCa { crl_pem, crl_number: held.crl_number + 1, crl_next_update: 100, ..held.clone() })
}

#[test]
fn gateways_at_once_leave_nothing_off_the_list_and_renew_once() -> Result<()> {
    let dir = scratch::Dir::new()?;
    for place in scratch::databases(dir.path())? {
        let gateways = (0..4).map(|_| Db::open(&place, &()).map(Trust::new)).collect::<Result<Vec<_>>>()?;
        let at_once = |work: &(dyn Fn(usize, &Trust) -> Result<()> + Sync)| {
            std::thread::scope(|scope| {
                let all: Vec<_> = gateways.iter().enumerate().map(|(i, trust)| scope.spawn(move || work(i, trust))).collect();
                all.into_iter().try_for_each(|w| w.join().map_err(|_| Error::internal_msg("a gateway panicked"))?)
            })
        };
        let founded = Mutex::new(Vec::new());
        at_once(&|i, trust| {
            let held = trust.found(ServiceCa { cert_pem: i.to_string(), ..ServiceCa::default() })?;
            founded.lock().map_err(|_| Error::internal_msg("poisoned"))?.push(held.cert_pem);
            for n in 0..8 {
                let (serial, service_id) = (format!("{i}{n}"), "app".to_owned());
                trust.add(&mut InstanceCertificate { serial, service_id, not_after: 50, ..InstanceCertificate::default() })?;
            }
            (0..8).try_for_each(|n| trust.revoke("app", &format!("{i}{n}"), 10, &sign).map(drop))
        })?;
        let founded = founded.into_inner().map_err(|_| Error::internal_msg("poisoned"))?;
        assert!(founded.len() == 4 && founded.windows(2).all(|two| two.first() == two.last()), "{place:?}: {founded:?}");
        let listed = || gateways.first().map_or(Ok(None), Trust::authority).map(Option::unwrap_or_default);
        let held = listed()?;
        assert_eq!((held.crl_number, held.crl_pem.split(',').count()), (32, 32), "{place:?}");

        // All of them see that the list is due; one of them replaces it, and
        // leaves off what has ended by then.
        at_once(&|_, trust| trust.renew_list(99, 60, &sign))?;
        assert_eq!(listed()?.crl_number, 32, "{place:?}: it is not due");
        let again = |held: &ServiceCa, revoked: &[InstanceCertificate]| {
            sign(held, revoked).map(|new| ServiceCa { crl_next_update: 200, ..new })
        };
        at_once(&|_, trust| trust.renew_list(100, 60, &again))?;
        let held = listed()?;
        assert_eq!((held.crl_number, held.crl_pem.as_str()), (33, ""), "{place:?}");

        let made = AtomicUsize::new(0);
        let make = |_: &ServiceCa| {
            let n = made.fetch_add(1, Ordering::Relaxed);
            Ok(ManagedCertificate { cert_pem: n.to_string(), renew_after: 20 + n as i64 * 20, ..ManagedCertificate::default() })
        };
        for (now, times) in [(10, 1), (19, 1), (20, 2)] {
            at_once(&|_, trust| trust.renewed("gateway", now, &make).map(drop))?;
            assert_eq!(made.load(Ordering::Relaxed), times, "{place:?} at {now}");
        }
    }
    Ok(())
}
