// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Hosts get their certificates, from an authority that visits them.

use std::sync::Arc;

use beerus::Result;
use gateon_proto::v1;

use super::tests::{Around, with_all};
use super::tls_tests::with_tls;
use crate::usecase::host_fake::{Visiting, age, ask_greeted, greet, presented, says, show};
use crate::usecase::object_tests::{entrypoint, route};
use crate::usecase::{Control, Note};

const PLACE: &str = "/.well-known/acme-challenge/v1sit";

/// Either everybody is sent on to TLS, or the dashboard is there for all and
/// every listed host gets a certificate.
fn settings(control: &Control, directory: String, is_open: bool) -> Result<()> {
    let acme = Some(v1::AcmeConfig { enabled: is_open, ca_server: directory, ..v1::AcmeConfig::default() });
    let domains = vec!["x.example.com".into(), "y.example.org".into()];
    let tls = v1::TlsConfig { auto_redirect: !is_open, acme, domains, ..v1::TlsConfig::default() };
    let ip = std::net::Ipv4Addr::LOCALHOST.into();
    let note = Note { who: "a".into(), ip, action: "update", resource: "settings", details: String::new() };
    let management = Some(v1::ManagementConfig { allow_public_management: is_open, ..v1::ManagementConfig::default() });
    control.save_settings(v1::GlobalConfig { tls: Some(tls), management, ..v1::GlobalConfig::default() }, true, note)
}

fn host(id: &str, rule: &str, asks: bool) -> v1::Route {
    let tls = Some(v1::RouteTLSConfig { acme_enabled: asks, ..v1::RouteTLSConfig::default() });
    v1::Route { rule: rule.into(), tls, ..route(id, "app", &[]) }
}

async fn tend(control: &Arc<Control>) -> Result<()> {
    control.run(Control::tend_trust).await?;
    control.run(Control::tend_hosts).await?;
    control.renew_managed().await
}

/// There is a listener with TLS, so that whoever comes without is sent on.
fn secure(control: &Control) -> Result<()> {
    let tls = Some(v1::TlsConfig { enabled: true, ..v1::TlsConfig::default() });
    control.save_object(v1::EntryPoint { tls, ..entrypoint("websecure", "127.0.0.1:8443") }, true).map(drop)
}

#[test]
fn a_host_that_is_to_have_a_certificate_gets_it_and_nobody_elses_does() -> Result<()> {
    with_all(secure, &[], async |to, Around { control, origin, .. }| {
        let authority = Visiting::of(&control, to)?;
        settings(&control, authority.directory(), false)?;
        tend(&control).await?;
        assert!(!authority.is_asked(), "nobody wants one");
        control.save_object(host("app", "Host(`app.example.com`)", true), true)?;
        control.save_object(host("own", "Host(`own.example.com`)", false), true)?;
        assert!(says(to, "app.example.com", PLACE).await?.starts_with("HTTP/1.1 307"), "nothing is known yet");
        tend(&control).await?;
        let held = presented(&control, "app.example.com")?;
        assert!(held.is_some() && presented(&control, "own.example.com")?.is_none());
        // What another host's own backend does about certificates is its own.
        for (host, path) in [("own.example.com", PLACE), ("app.example.com", "/.well-known/acme-challenge/a/b")] {
            assert!(says(to, host, path).await?.starts_with("HTTP/1.1 307"), "{host} {path}");
        }
        assert!(origin.asked.borrow().is_empty());
        // A new one is presented without a restart.
        tend(&control).await?;
        assert_eq!(presented(&control, "app.example.com")?, held, "it is not due");
        age(&control, "app.example.com")?;
        tend(&control).await?;
        let renewed = presented(&control, "app.example.com")?;
        assert!(renewed.is_some() && renewed != held);
        // Nobody renews what nobody wants.
        control.delete_object::<v1::Route>("app")?;
        age(&control, "app.example.com")?;
        tend(&control).await?;
        assert_eq!(age(&control, "app.example.com")?, None);
        Ok(())
    })
}

#[test]
fn a_host_that_cannot_be_visited_is_tried_again_later() -> Result<()> {
    with_all(secure, &[], async |to, Around { control, .. }| {
        let authority = Visiting::of(&control, to)?;
        settings(&control, authority.directory(), false)?;
        control.save_object(host("app", "Host(`app.example.com`)", true), true)?;
        authority.loses_its_way(true, to);
        tend(&control).await?;
        authority.loses_its_way(false, to);
        tend(&control).await?;
        assert!(presented(&control, "app.example.com")?.is_none(), "an authority does not like to be asked at once");
        let (held, why) = age(&control, "app.example.com")?.unwrap_or_default();
        assert!(held.is_empty() && why.contains("no such record"), "{why}");
        assert!(!control.env().data_dir.join("certs/managed").exists(), "there is nothing to present, and no file says so");
        tend(&control).await?;
        assert!(presented(&control, "app.example.com")?.is_some());
        Ok(())
    })
}

#[test]
fn a_host_of_a_whole_domain_has_the_terms_of_that_domain() -> Result<()> {
    with_all(secure, &[], async |to, Around { control, .. }| {
        let authority = Visiting::of(&control, to)?;
        settings(&control, authority.directory(), false)?;
        control.save_object(host("all", "Host(`*.example.com`)", true), true)?;
        tend(&control).await?;
        let held = presented(&control, "x.example.com")?;
        assert!(held.is_some() && presented(&control, "z.example.com")?.is_none(), "only who is listed has one");
        assert_eq!(age(&control, "z.example.com")?, None);
        // What is asked of the clients of the domain is asked at this host
        // too, which has a certificate of its own.
        let option = v1::TLSOption { id: "known".into(), min_tls_version: "TLS1.3".into(), ..v1::TLSOption::default() };
        control.save_object(option, true)?;
        let mut all = host("all", "Host(`*.example.com`)", true);
        all.tls.get_or_insert_default().option_id = "known".into();
        control.save_object(all, true)?;
        assert_eq!(presented(&control, "x.example.com")?, held);
        control.delete_object::<v1::TLSOption>("known")?;
        assert!(presented(&control, "x.example.com")?.is_none(), "nobody knows what would have been asked");
        Ok(())
    })
}

#[test]
fn a_listed_host_without_a_route_answers_before_the_dashboard_does() -> Result<()> {
    with_all(secure, &[], async |to, Around { control, .. }| {
        let authority = Visiting::of(&control, to)?;
        settings(&control, authority.directory(), true)?;
        tend(&control).await?;
        for host in ["x.example.com", "y.example.org"] {
            assert!(presented(&control, host)?.is_some(), "{host}");
        }
        Ok(())
    })
}

/// Has hosts shown to be ours in this way, in whatever else is set.
fn way(control: &Control, directory: String, name: &str) -> Result<()> {
    let mut all = (*control.config()).clone();
    let acme = v1::AcmeConfig { ca_server: directory, challenge_type: name.into(), ..v1::AcmeConfig::default() };
    all.tls.get_or_insert_default().acme = Some(acme);
    let ip = std::net::Ipv4Addr::LOCALHOST.into();
    control.save_settings(all, true, Note { who: "a".into(), ip, action: "update", resource: "settings", details: String::new() })
}

#[test]
fn a_host_can_be_shown_to_be_ours_in_a_handshake() -> Result<()> {
    with_tls("RequireAndVerifyClientCert", &[], async |safe, Around { control, .. }| {
        let authority = Visiting::of(&control, safe.at)?;
        control.save_object(host("app", "Host(`app.example.com`)", true), true)?;
        let was = age(&control, "app.example.com")?;
        way(&control, authority.directory(), "http")?;
        tend(&control).await?;
        let failed = age(&control, "app.example.com")?.unwrap_or_default();
        assert!(was.is_none() && failed.0.is_empty(), "nobody answers without TLS here");
        way(&control, authority.directory(), "tls-alpn")?;
        tend(&control).await?;
        let (held, why) = age(&control, "app.example.com")?.unwrap_or_default();
        assert!(held.starts_with("-----BEGIN CERTIFICATE"), "{why}");
        let at = safe.at;
        let after = kinetio::spawn_blocking(move || greet(at, "app.example.com")).await;
        assert!(after.is_err(), "nothing is shown any longer");
        Ok(())
    })
}

#[test]
fn who_greets_a_host_as_an_authority_is_served_nothing() -> Result<()> {
    with_tls("RequireAndVerifyClientCert", &[], async |safe, Around { control, origin, .. }| {
        control.save_object(host("open", "Host(`open.example`)", false), true)?;
        let at = safe.at;
        show(&control, "open.example", true).await?;
        let seen = kinetio::spawn_blocking(move || greet(at, "open.example")).await?;
        assert!(seen.is_some());
        for host in ["new.example", "Open.Example"] {
            // Only the host that is being looked at, by whatever case.
            let seen = kinetio::spawn_blocking(move || greet(at, host)).await;
            assert_eq!(seen.is_ok(), host == "Open.Example", "{host}");
        }
        // Everybody has to show a certificate here, and it did not.
        for path in ["/r/a", "/healthz", "/v1/status"] {
            let said = kinetio::spawn_blocking(move || ask_greeted(at, "open.example", path)).await?;
            assert!(said.starts_with("HTTP/1.1 421"), "{path} {said}");
        }
        assert!(origin.asked.borrow().is_empty());
        show(&control, "open.example", false).await?;
        assert!(kinetio::spawn_blocking(move || greet(at, "open.example")).await.is_err());
        Ok(())
    })
}
