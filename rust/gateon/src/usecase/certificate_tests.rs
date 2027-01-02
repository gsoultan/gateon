// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which certificates are kept and which are refused.

use std::fs;

use beerus::{Code, Error, Result};
use gateon_proto::v1;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, date_time_ymd};

use super::Control;
use super::object_tests::{service, started};
use super::settings_tests::note;
use crate::domain::certificate::{built_ins, judge, pair};
use crate::scratch;

/// Certificate and key, as PEM.
pub(crate) struct Made(pub(crate) String, pub(crate) String);

pub(crate) fn made(name: &str, years: (i32, i32), by: Option<&Issuer<'_, KeyPair>>) -> Result<Made> {
    let mut params = CertificateParams::new(vec![name.to_owned()]).map_err(Error::internal)?;
    params.distinguished_name.push(DnType::CommonName, name);
    (params.not_before, params.not_after) = (date_time_ymd(years.0, 1, 1), date_time_ymd(years.1, 1, 1));
    let key = KeyPair::generate().map_err(Error::internal)?;
    let certificate = match by {
        Some(issuer) => params.signed_by(&key, issuer),
        None => params.self_signed(&key),
    };
    Ok(Made(certificate.map_err(Error::internal)?.pem(), key.serialize_pem()))
}

pub(crate) fn authority(name: &str) -> Result<(Issuer<'static, KeyPair>, String)> {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().map_err(Error::internal)?;
    let pem = params.self_signed(&key).map_err(Error::internal)?.pem();
    Ok((Issuer::new(params, key), pem))
}

fn refused<T>(done: Result<T>) -> bool {
    done.is_err_and(|e| e.code == Code::INVALID)
}

#[test]
fn a_certificate_is_judged_by_what_a_client_will_say() -> Result<()> {
    let (issuer, root) = authority("the root")?;
    let (_, other) = authority("another root")?;
    let good = made("a.example", (2020, 2100), Some(&issuer))?;
    let loaded = pair(good.0.as_bytes(), good.1.as_bytes())?;
    let said = judge(&loaded, Some(root.as_bytes()))?;
    assert!(said.valid && said.warnings.is_empty() && said.recommended_ciphers.len() == 3, "{said:?}");
    let said = judge(&loaded, Some(other.as_bytes()))?;
    assert!(said.warnings.iter().any(|w| w.contains("issuer")), "{said:?}");
    for (years, word) in [((2001, 2002), "expired"), ((2090, 2100), "not valid yet")] {
        let made = made("b.example", years, None)?;
        let said = judge(&pair(made.0.as_bytes(), made.1.as_bytes())?, None)?;
        assert!(!said.valid && said.warnings.iter().any(|w| w.contains(word)), "{said:?}");
    }
    let stranger = made("a.example", (2020, 2100), None)?;
    assert!(pair(good.0.as_bytes(), stranger.1.as_bytes()).is_err_and(|e| e.message.contains("not the certificate's")));
    Ok(())
}

#[test]
fn the_built_in_authorities_are_what_was_published() -> Result<()> {
    let all = built_ins()?;
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|a| !a.expired && a.subject.contains("loud") && a.r#ref.starts_with("builtin:")), "{all:?}");
    Ok(())
}

#[test]
fn a_file_is_kept_when_it_is_what_it_is_called() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let Made(certificate, key) = made("shop.example", (2020, 2100), None)?;
    for (name, content) in [
        ("../a.crt", &certificate),
        ("/etc/a.crt", &certificate),
        (".a.crt", &certificate),
        ("a b.crt", &certificate),
        ("a.sh", &certificate),
        ("", &certificate),
        ("a.crt", &key),
        ("a.key", &certificate),
        ("a.pem", &"hello".to_owned()),
        ("a.crt", &"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned()),
        ("a.crt", &certificate.repeat(4_000)),
    ] {
        assert!(refused(control.store_certificate(name, content.as_bytes())), "{name:?}");
    }
    assert!(!dir.path().join("certs").exists());
    let stored = control.store_certificate("shop.crt", certificate.as_bytes())?;
    assert!(stored.path == "certs/shop.crt" && !stored.is_replaced);
    assert!(control.store_certificate("shop.crt", certificate.as_bytes())?.is_replaced);
    let pasted = control.paste_certificate(&certificate, "cert")?;
    assert!(pasted.path.starts_with("certs/shop_example_") && pasted.path.ends_with(".crt"), "{}", pasted.path);
    let pasted = control.paste_certificate(&key, "key")?;
    assert!(refused(control.paste_certificate(&key, "cert")) && refused(control.paste_certificate("", "")));
    assert_eq!(fs::read_dir(dir.path().join("certs"))?.count(), 3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &str| fs::metadata(dir.path().join(path)).map(|m| m.permissions().mode() & 0o777);
        assert_eq!((mode("certs")?, mode(&pasted.path)?), (0o700, 0o600));
    }
    Ok(())
}

fn with(control: &Control, certificate: &v1::Certificate) -> Result<()> {
    let tls = v1::TlsConfig { certificates: vec![certificate.clone()], ..v1::TlsConfig::default() };
    control.save_settings(v1::GlobalConfig { tls: Some(tls), ..v1::GlobalConfig::default() }, true, note())
}

#[test]
fn a_certificate_no_listener_could_present_is_not_saved() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let Made(certificate, key) = made("shop.example", (2020, 2100), None)?;
    let (cert_file, key_file) = (
        control.store_certificate("a.crt", certificate.as_bytes())?.path,
        control.store_certificate("a.key", key.as_bytes())?.path,
    );
    let good = v1::Certificate { id: "a".into(), name: "shop".into(), cert_file, key_file, ..v1::Certificate::default() };
    for bad in [
        v1::Certificate { cert_file: "certs/b.crt".into(), ..good.clone() },
        v1::Certificate { key_file: String::new(), ..good.clone() },
        v1::Certificate { ca_file: "builtin:nobody".into(), ..good.clone() },
        v1::Certificate { cert_file: "certs".into(), ..good.clone() },
    ] {
        assert!(refused(with(&control, &bad)), "{bad:?}");
    }
    with(&control, &good)?;
    assert!(control.validated(vec![good.clone()]).iter().all(|c| c.validation.as_ref().is_some_and(|v| v.valid)));
    let ends: Vec<_> = control.measures().expiries.iter().map(|e| (e.domain.clone(), e.name.clone())).collect();
    assert_eq!(ends, [("shop.example".to_owned(), "shop".to_owned())]);
    with(&control, &v1::Certificate { name: "store".into(), ..good.clone() })?;
    assert_eq!(control.measures().expiries.first().map(|e| e.name.clone()).as_deref(), Some("store"));
    with(&control, &good)?;
    // Losing the file shows, and keeps nobody from saving something else.
    fs::remove_file(dir.path().join("certs").join("a.key"))?;
    let shown = control.validated(vec![good.clone()]);
    let said = shown.first().and_then(|c| c.validation.clone()).unwrap_or_default();
    assert!(!said.valid && said.warnings.iter().any(|w| w.contains("no such file")), "{said:?}");
    with(&control, &good)
}

#[test]
fn a_service_can_name_the_files_that_were_sent_here() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let Made(certificate, key) = made("gateway", (2020, 2100), None)?;
    let stranger = made("gateway", (2020, 2100), None)?;
    let (cert_file, key_file) = (
        control.store_certificate("a.crt", certificate.as_bytes())?.path,
        control.store_certificate("a.key", key.as_bytes())?.path,
    );
    let other = control.store_certificate("b.key", stranger.1.as_bytes())?.path;
    let good = v1::TlsClientConfig { enabled: true, ca_file: cert_file.clone(), cert_file, key_file, ..Default::default() };
    let with = |tls: &v1::TlsClientConfig| v1::Service { tls_client_config: Some(tls.clone()), ..service("app", "https://app") };
    for bad in [
        v1::TlsClientConfig { key_file: other, ..good.clone() },
        v1::TlsClientConfig { ca_file: good.key_file.clone(), ..good.clone() },
        v1::TlsClientConfig { crl_file: good.cert_file.clone(), ..good.clone() },
        v1::TlsClientConfig { ca_file: "certs/none.crt".into(), ..good.clone() },
    ] {
        assert!(refused(control.save_object(with(&bad), true)), "{bad:?}");
    }
    control.save_object(with(&good), true)?;
    fs::remove_file(dir.path().join("certs").join("a.key"))?;
    control.save_object(v1::Service { name: "renamed".into(), ..with(&good) }, true).map(drop)
}
