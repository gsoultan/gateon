// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether an app is published as the plan says, or not at all.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use beerus::{Code, Result};
use gateon_proto::v1::{self, CertificateSource as Source, PublishRequest, PublishResult};
use kinetio::block_on;

use super::cloudflare::ServicesAt;
use super::control::Control;
use super::first_run_tests::env;
use super::managed::By;
use super::object_tests::started;
use super::objects::Kept;
use super::publish_fake::Fake;
use super::trail::Note;
use crate::data::ManagedCertificate;
use crate::data::names::tests::name_server;
use crate::domain::certificate::pair;
use crate::domain::fail::{NOT_READY, RATE, ROLE};
use crate::scratch;

pub(super) const TOKEN: &str = "cf-t0ken";

fn note() -> Note {
    Note { who: "olga".into(), ip: IpAddr::from([127, 0, 0, 1]), action: "publish", resource: "route", details: String::new() }
}

/// A gateway with a listener and a token, whose Cloudflare is a stand-in.
fn gateway(dir: &scratch::Dir, has_key: bool) -> Result<(Arc<Control>, Fake)> {
    gateway_with(dir, has_key, Duration::from_secs(20))
}

fn gateway_with(dir: &scratch::Dir, has_key: bool, patience: Duration) -> Result<(Arc<Control>, Fake)> {
    started(dir)?;
    let mut env = env(dir.path())?;
    env.encryption_key = has_key.then(|| "fedcba9876543210fedcba9876543210".into());
    env.publish_patience = patience;
    let (control, fake) = (Control::open(env)?, Fake::new()?);
    let resolver = Some(name_server(&["ada.ns.cloudflare.com"], "not what is asked")?);
    *control.services_at.lock().unwrap_or_else(PoisonError::into_inner) =
        ServicesAt { cloudflare: fake.url.clone(), resolver, patience: Duration::from_millis(60), turnstile: String::new() };
    control.edit_settings(true, note(), |config| {
        config.cloudflare.get_or_insert_default().api_token = TOKEN.into();
        config.tls.get_or_insert_default().acme.get_or_insert_default().ca_server = format!("{}/acme/directory", fake.url);
    })?;
    let tls = Some(v1::TlsConfig { enabled: true, ..v1::TlsConfig::default() });
    control.save_object(v1::EntryPoint { id: "web".into(), address: ":443".into(), tls, ..v1::EntryPoint::default() }, true)?;
    Ok((control, fake))
}

fn asked() -> PublishRequest {
    PublishRequest {
        host: "app.example.com".into(),
        upstream_url: "10.0.0.12:8080".into(),
        public_address: "192.0.2.10".into(),
        ..PublishRequest::default()
    }
}

fn publish(control: &Arc<Control>, asked: &PublishRequest) -> Result<PublishResult> {
    block_on(async {
        let plan = control.plan_publish(asked.clone()).await?;
        assert_eq!(plan.blockers, Vec::<String>::new());
        control.publish(asked.clone(), &plan.plan_hash, true, note()).await
    })
}

/// All there is that publishing may change, here and at Cloudflare.
fn state(control: &Control, fake: &Fake) -> Result<String> {
    fn all<T: Kept + std::fmt::Debug>(control: &Control) -> Vec<String> {
        control.objects.all::<T>().values().map(|item| format!("{item:?}")).collect()
    }
    let tls = control.config().tls.clone().unwrap_or_default();
    let managed = control.trust()?.all_managed(0, 100)?.0;
    let managed: Vec<_> = managed.iter().map(|held| (&held.id, &held.provider_id, &held.hosts)).collect();
    let told = fake.told();
    Ok(format!(
        "{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{managed:?}\n{:?}\n{:?}\n{:?}\n{}",
        all::<v1::Route>(control),
        all::<v1::Service>(control),
        all::<v1::Middleware>(control),
        all::<v1::TLSOption>(control),
        tls.certificates,
        tls.client_authorities,
        told.records,
        told.signed.keys(),
        told.given.keys(),
        told.is_showing
    ))
}

fn outcomes(result: &PublishResult) -> Vec<(String, String)> {
    result.steps.iter().map(|s| (s.kind.clone(), s.outcome.clone())).collect()
}

fn route(control: &Control, id: &str) -> v1::Route {
    control.objects.all::<v1::Route>().get(id).map(|r| v1::Route::clone(r)).unwrap_or_default()
}

/// The certificate and key a route names, as they are on the disk.
fn files(control: &Control, dir: &scratch::Dir, route: &v1::Route) -> Result<(String, String)> {
    let ids = route.tls.clone().unwrap_or_default().certificate_ids;
    let held = control.config().tls.clone().unwrap_or_default().certificates;
    let held = held.into_iter().find(|c| ids.contains(&c.id)).unwrap_or_default();
    Ok((fs::read_to_string(dir.path().join(held.cert_file))?, fs::read_to_string(dir.path().join(held.key_file))?))
}

#[test]
fn an_app_is_published_as_the_plan_says() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    fake.told().slow = 2;
    control.services_at.lock().unwrap_or_else(PoisonError::into_inner).patience = Duration::from_secs(10);
    let plan = block_on(control.plan_publish(asked()))?;
    let result = publish(&control, &asked())?;
    assert!(result.ok && !result.rolled_back, "{result:?}");
    assert_eq!(result.url, "https://app.example.com/");
    let kinds = [
        "certificate",
        "service",
        "middleware",
        "middleware",
        "middleware",
        "middleware",
        "client_authority",
        "tls_option",
        "certificate",
        "zone_setting",
        "route",
        "dns_record",
    ];
    assert_eq!(outcomes(&result), kinds.map(|kind| (kind.to_owned(), "done".to_owned())));
    // What was done is what was shown, in whatever order.
    let shown = |steps: &[v1::PublishStep]| {
        let mut all: Vec<_> = steps.iter().map(|s| (s.kind.clone(), s.action.clone(), s.name.clone())).collect();
        all.sort();
        all
    };
    assert_eq!(shown(&plan.steps), shown(&result.steps));
    let route = route(&control, &result.route_id);
    assert_eq!((route.rule.as_str(), route.entrypoints.as_slice()), ("Host(`app.example.com`)", &["web".to_owned()][..]));
    assert_eq!((route.service_id.as_str(), route.middlewares.len()), (result.service_id.as_str(), 4));
    let option = route.tls.clone().unwrap_or_default().option_id;
    let option = control.objects.all::<v1::TLSOption>().get(&option).cloned().unwrap_or_default();
    assert_eq!(option.client_auth_type, "RequireAndVerifyClientCert");
    assert_eq!(option.client_authority_ids, ["publish-gateon-origin-pull"]);
    let (certificate, key) = files(&control, &dir, &route)?;
    pair(certificate.as_bytes(), key.as_bytes())?;
    let told = fake.told();
    assert_eq!(told.signed.values().collect::<Vec<_>>(), [&certificate]);
    assert!(told.is_showing && told.given.len() == 1);
    let record = ("A".to_owned(), "app.example.com".to_owned(), "192.0.2.10".to_owned(), true);
    assert_eq!(told.records.values().collect::<Vec<_>>(), [&record]);
    drop(told);
    // A second one shares what can be shared.
    let second = publish(&control, &PublishRequest { host: "two.example.com".into(), ..asked() })?;
    let kinds: Vec<_> = second.steps.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(kinds, ["certificate", "service", "route", "dns_record"]);
    let again = block_on(control.plan_publish(asked()))?.blockers.join("\n");
    assert!(again.contains("already serves app.example.com/") && again.contains("already exists"), "{again}");
    Ok(())
}

#[test]
fn nothing_is_left_of_what_failed() -> Result<()> {
    for refused in [
        "POST /certificates",
        "POST /zones/z1/origin_tls_client_auth",
        "GET /zones/z1/origin_tls_client_auth/",
        "PATCH /zones/z1/settings/tls_client_auth",
        "POST /zones/z1/dns_records",
    ] {
        let dir = scratch::Dir::new()?;
        let (control, fake) = gateway(&dir, true)?;
        let before = state(&control, &fake)?;
        fake.told().refuses = Some(refused.into());
        let result = publish(&control, &PublishRequest { mutual_tls: true, ..asked() })?;
        assert!(!result.ok && result.rolled_back && result.error.contains("not with this token"), "{refused}: {result:?}");
        let last = result.steps.last().cloned().unwrap_or_default();
        assert_eq!((last.outcome.as_str(), &last.error), ("failed", &result.error));
        let others = result.steps.split_last().map(|(_, rest)| rest).unwrap_or_default();
        assert!(others.iter().all(|s| s.outcome == "rolled_back"), "{refused}: {result:?}");
        if refused.ends_with("dns_records") {
            // The last thing that was done is the first that is undone.
            let told = fake.told();
            let undone = told.asked.iter().skip_while(|(method, path, _)| method != "POST" || !path.ends_with("z1/dns_records"));
            let undone: Vec<_> =
                undone.skip(1).filter_map(|(_, path, _)| path.split('/').rev().nth(1).map(str::to_owned)).collect();
            assert_eq!(undone, ["settings", "origin_tls_client_auth", "certificates"]);
        }
        // The gateway's own certificate for services is nobody's app's.
        let after = state(&control, &fake)?.replace(r#"("gateon-service-client", "", "gateon service client")"#, "");
        assert_eq!(after, before, "{refused}");
    }
    Ok(())
}

#[test]
fn what_cannot_be_taken_back_is_said() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    fake.told().refuses = Some("GET /zones/z1/settings/tls_client_auth".into());
    let plan = block_on(control.plan_publish(asked()))?;
    assert!(plan.warnings.iter().any(|w| w.contains("could not be read")), "{plan:?}");
    // It may have been on all along, so it is not turned off.
    fake.told().also_refuses = Some("POST /zones/z1/dns_records".into());
    let result = block_on(control.publish(asked(), &plan.plan_hash, true, note()))?;
    let left: Vec<_> = result.steps.iter().filter(|s| s.outcome == "rollback_failed").map(|s| s.kind.as_str()).collect();
    assert_eq!((result.ok, left), (false, vec!["zone_setting"]));
    assert!(fake.told().is_showing);
    Ok(())
}

#[test]
fn only_what_was_reviewed_is_done_and_only_by_who_may() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    let before = state(&control, &fake)?;
    let plan = block_on(control.plan_publish(asked()))?;
    let try_it = |mark: &str, is_admin| {
        block_on(control.publish(asked(), mark, is_admin, note())).map(|r| r.ok).map_err(|e| (e.code, e.message))
    };
    assert!(matches!(try_it("other", true), Err((code, _)) if code == *NOT_READY));
    assert!(matches!(try_it(&plan.plan_hash, false), Err((Code::FORBIDDEN, _))));
    {
        let _turn = control.publishing.begin("app.example.com")?;
        assert!(matches!(try_it(&plan.plan_hash, true), Err((code, _)) if code == *RATE));
        let others: Vec<_> = (0..3).map(|i| control.publishing.begin(&i.to_string())).collect::<Result<_>>()?;
        assert!(control.publishing.begin("more").is_err());
        drop(others);
    }
    fake.told().records.insert("x".into(), ("A".into(), "app.example.com".into(), "192.0.2.99".into(), true));
    assert!(matches!(try_it(&plan.plan_hash, true), Err((_, why)) if why.contains("already has a record")));
    fake.told().records.clear();
    assert_eq!(state(&control, &fake)?, before);
    assert_eq!(try_it(&plan.plan_hash, true), Ok(true));
    Ok(())
}

#[test]
fn lets_encrypt_is_shown_a_record_which_is_then_removed() -> Result<()> {
    for has_key in [true, false] {
        let dir = scratch::Dir::new()?;
        let (control, fake) = gateway(&dir, has_key)?;
        fake.told().stale = 1;
        let direct = PublishRequest { dns_only: true, ..asked() };
        let result = publish(&control, &direct)?;
        assert!(result.ok, "{result:?}");
        let (certificate, key) = files(&control, &dir, &route(&control, &result.route_id))?;
        pair(certificate.as_bytes(), key.as_bytes())?;
        let told = fake.told();
        assert!(told.records.values().all(|(kind, .., is_proxied)| kind == "A" && !is_proxied), "{:?}", told.records);
        assert!(
            told.asked
                .iter()
                .any(|(_, path, body)| path.ends_with("dns_records") && body.contains("_acme-challenge.app.example.com"))
        );
        drop(told);
        let held = control.trust()?.all_managed(0, 10)?.0;
        let held = held.first().cloned().unwrap_or_default();
        // 90 days, so with a third of them to go.
        assert_eq!((held.not_after - held.renew_after + 43_200) / 86_400, 30);
        assert_eq!(held.key_pem.starts_with("enc:"), has_key);
    }
    for refused in ["POST /acme/check", "POST /acme/finish", "POST /acme/signed"] {
        let dir = scratch::Dir::new()?;
        let (control, fake) = gateway(&dir, true)?;
        let before = state(&control, &fake)?;
        fake.told().refuses = Some(refused.into());
        let result = publish(&control, &PublishRequest { dns_only: true, ..asked() })?;
        assert!(!result.ok && result.error.contains("says: refused"), "{refused}: {result:?}");
        assert_eq!(state(&control, &fake)?, before, "{refused}");
    }
    Ok(())
}

/// Makes every certificate due.
fn age(control: &Control) -> Result<()> {
    for mut held in control.trust()?.all_managed(0, 100)?.0 {
        held.renew_after = 1;
        control.trust()?.replace_managed(&held)?;
    }
    Ok(())
}

#[test]
fn certificates_are_renewed_and_the_old_ones_revoked() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    let result = publish(&control, &asked())?;
    let route = route(&control, &result.route_id);
    let (before, old) = (files(&control, &dir, &route)?, fake.told().signed.clone());
    let given = fake.told().given.clone();
    block_on(control.renew_managed())?;
    assert_eq!(files(&control, &dir, &route)?, before);
    age(&control)?;
    fake.told().refuses = Some("POST /certificates".into());
    block_on(control.renew_managed())?;
    let held = |is_host: bool| -> Result<_> {
        let all = control.trust()?.all_managed(0, 100)?.0;
        Ok(all.into_iter().find(|h| (h.hosts == "app.example.com") == is_host).unwrap_or_default())
    };
    assert!(held(true)?.last_error.contains("not with this token"));
    assert_eq!((files(&control, &dir, &route)?, fake.told().signed.clone()), (before.clone(), old.clone()));
    // The zone's was renewed beside it, and the old one is no longer given.
    assert!(held(false)?.last_error.is_empty());
    assert!(fake.told().given.len() == 1 && fake.told().given != given);
    fake.told().refuses = None;
    block_on(control.renew_managed())?;
    assert_eq!(fake.told().signed, old, "it is tried again in an hour, not at once");
    Ok(())
}

#[test]
fn a_renewed_certificate_takes_the_place_of_the_old_one() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    let result = publish(&control, &PublishRequest { allow_any_source: true, ..asked() })?;
    let route = route(&control, &result.route_id);
    let (before, old) = (files(&control, &dir, &route)?, fake.told().signed.clone());
    age(&control)?;
    block_on(control.renew_managed())?;
    let after = files(&control, &dir, &route)?;
    assert!(after != before, "the file is another one");
    pair(after.0.as_bytes(), after.1.as_bytes())?;
    assert_eq!(fake.told().signed.values().collect::<Vec<_>>(), [&after.0]);
    assert!(old.keys().all(|id| !fake.told().signed.contains_key(id)));
    // Another gateway on the database writes it too.
    let id = route.tls.unwrap_or_default().certificate_ids.concat();
    let file = dir.path().join(format!("certs/managed/{}.crt", id.trim_start_matches("managed-")));
    fs::remove_file(&file)?;
    control.tend_trust()?;
    assert_eq!(fs::read_to_string(&file)?, after.0);
    Ok(())
}

fn certified(control: &Arc<Control>, id: &str, host: &str, source: Source) -> Result<v1::Route> {
    let (note, asks) = (note(), v1::RouteTLSConfig { certificate_source: source, ..v1::RouteTLSConfig::default() });
    let held = control.objects.all::<v1::Route>().get(id).and_then(|r| r.tls.clone()).unwrap_or_default();
    let tls =
        Some(v1::RouteTLSConfig { certificate_source: source, ..if held.certificate_ids.is_empty() { asks } else { held } });
    let mut route =
        v1::Route { id: id.into(), rule: format!("Host(`{host}`)"), service_id: "app".into(), tls, ..v1::Route::default() };
    let by = By { is_admin: true, note: &note };
    block_on(async {
        let new = control.certify(&mut route, &by, true, control.publish_deadline()).await?;
        let saved = control.save_object(route, true);
        if let Some(new) = new {
            control.certified(new, saved.is_ok(), &by).await;
        }
        saved
    })
}

#[test]
fn a_route_gets_the_certificate_it_asks_for() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    control.save_object(super::object_tests::service("app", "http://10.0.0.7:80"), true)?;
    let issuers = |control: &Control| -> Result<BTreeMap<String, String>> {
        Ok(control.trust()?.all_managed(0, 100)?.0.into_iter().map(|h| (h.hosts, h.issuer)).collect())
    };
    let of = |route: &v1::Route| route.tls.clone().unwrap_or_default();
    // Nobody knows yet how it is visited: one that every browser knows.
    let first = certified(&control, "r", "app.example.com", Source::Auto)?;
    assert_eq!(issuers(&control)?, [("app.example.com".into(), "acme_dns01".into())].into());
    assert!(!of(&first).acme_enabled && of(&first).certificate_ids.len() == 1);
    // Saved again, it has what it asks for.
    assert_eq!(of(&certified(&control, "r", "app.example.com", Source::Auto)?), of(&first));
    // For another host it needs another, and nobody has the first any more.
    let proxied = ("A".into(), "new.example.com".into(), "192.0.2.1".into(), true);
    fake.told().records.insert("x".into(), proxied);
    certified(&control, "r", "new.example.com", Source::Auto)?;
    assert_eq!(issuers(&control)?, [("new.example.com".into(), "cloudflare_origin_ca".into())].into());
    assert_eq!(control.config().tls.clone().unwrap_or_default().certificates.len(), 1);
    assert_eq!(fake.told().signed.len(), 1);
    // A route that is not saved leaves none behind.
    let before = state(&control, &fake)?;
    assert!(certified(&control, "a/b", "other.example.com", Source::Auto).is_err());
    assert_eq!(state(&control, &fake)?, before);
    // Over HTTP it is had when the first visitor comes.
    let later = certified(&control, "r", "new.example.com", Source::AcmeHttp01)?;
    assert!(of(&later).acme_enabled && of(&later).certificate_ids.is_empty());
    assert!(issuers(&control)?.is_empty() && fake.told().signed.is_empty());
    let mut route = v1::Route { rule: "Host(`app.example.com`)".into(), ..later };
    let (note, before) = (note(), state(&control, &fake)?);
    route.tls = Some(v1::RouteTLSConfig { certificate_source: Source::Auto, ..v1::RouteTLSConfig::default() });
    let by = By { is_admin: false, note: &note };
    let refused = block_on(control.certify(&mut route, &by, false, control.publish_deadline()));
    assert!(refused.is_err_and(|e| e.code == *ROLE));
    assert_eq!(state(&control, &fake)?, before);
    // Visited without Cloudflare in between, browsers have to know it.
    fake.told().records.insert("x".into(), ("A".into(), "direct.example.com".into(), "192.0.2.1".into(), false));
    certified(&control, "d", "direct.example.com", Source::Auto)?;
    assert_eq!(issuers(&control)?.get("direct.example.com").map(String::as_str), Some("acme_dns01"));
    for (host, source, why) in [
        ("*.example.com", Source::Auto, "names one host"),
        ("app.example.com", Source::Existing, "can be Automatic"),
        ("app.example.org", Source::CloudflareOriginCa, "needs an API token that can see its zone"),
    ] {
        let refusal = certified(&control, "s", host, source).err().map(|e| e.message).unwrap_or_default();
        assert!(refusal.contains(why), "{refusal}");
    }
    Ok(())
}

#[test]
fn routes_that_looked_for_the_shared_certificate_go_along() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (without, _) = gateway(&dir, false)?;
    // Without a key to encrypt with, the shared one is looked for.
    let first = publish(&without, &PublishRequest { host: "old.example.com".into(), ..asked() })?;
    assert!(first.ok, "{first:?}");
    drop(without);
    let (control, fake) = gateway(&dir, true)?;
    fake.told().is_showing = true;
    let before = route(&control, &first.route_id).tls;
    let option = |control: &Control| {
        let id = route(control, &first.route_id).tls.unwrap_or_default().option_id;
        control.objects.all::<v1::TLSOption>().get(&id).map(|o| o.name.clone()).unwrap_or_default()
    };
    assert_eq!(option(&control), "publish-tls13-cloudflare-only");
    fake.told().refuses = Some("POST /zones/z1/dns_records".into());
    let failed = publish(&control, &asked())?;
    assert!(failed.steps.iter().any(|s| s.action == "update" && s.outcome == "rolled_back"), "{failed:?}");
    assert_eq!(route(&control, &first.route_id).tls, before);
    fake.told().refuses = None;
    // What somebody changes while it is being done is not overridden.
    for what in ["option", "route"] {
        let (other, id) = (control.clone(), first.route_id.clone());
        let happens = move || {
            let all = other.objects.all::<v1::TLSOption>();
            let held = all.values().find(|o| o.name == "publish-tls13-cloudflare-zone").cloned().unwrap_or_default();
            let _ = if what == "option" {
                other
                    .save_object(v1::TLSOption { client_auth_type: "RequestClientCert".into(), ..(*held).clone() }, true)
                    .map(drop)
            } else {
                let change = |route: &mut v1::Route| {
                    route.tls.get_or_insert_default().option_id.clear();
                    Ok(())
                };
                other.edit_object(&id, true, change).map(drop)
            };
        };
        *fake.meanwhile.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(happens));
        let failed = publish(&control, &asked())?;
        let why = if what == "option" { "does not check clients" } else { "was changed meanwhile" };
        assert!(!failed.ok && failed.error.contains(why), "{failed:?}");
    }
    assert_eq!(option(&control), "");
    control.edit_object(&first.route_id, true, |route: &mut v1::Route| {
        route.tls.clone_from(&before);
        Ok(())
    })?;
    assert!(publish(&control, &asked())?.ok);
    assert_eq!(option(&control), "publish-tls13-cloudflare-zone");
    Ok(())
}

#[test]
fn a_certificate_nobody_has_is_revoked_and_one_somebody_has_is_not() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    publish(&control, &PublishRequest { allow_any_source: true, ..asked() })?;
    let held = || -> Result<_> { Ok(control.trust()?.all_managed(0, 10)?.0.into_iter().next().unwrap_or_default()) };
    let (old, before) = (held()?, fake.told().signed.clone());
    // It cannot be written here: the old one is presented, and stays good.
    let files = dir.path().join("certs/managed");
    fs::remove_dir_all(&files)?;
    fs::write(&files, "")?;
    assert!(block_on(control.renew_one(old.clone())).is_err());
    assert!(fake.told().signed.contains_key(&old.provider_id) && fake.told().signed.contains_key(&held()?.provider_id));
    fs::remove_file(&files)?;
    fake.told().signed = before.clone();
    // It was removed while it was being renewed.
    control.trust()?.remove_managed(&old.id)?;
    block_on(control.renew_one(old))?;
    assert_eq!(fake.told().signed, before);
    Ok(())
}

#[test]
fn an_authority_that_asks_for_too_much_is_given_nothing() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    let direct = PublishRequest { dns_only: true, ..asked() };
    for (other, more, why) in [(Some("www.example.com"), 0, "was not asked about"), (None, 4, "wants 5 proofs")] {
        (fake.told().other_host, fake.told().more_proofs) = (other.map(str::to_owned), more);
        let result = publish(&control, &direct)?;
        assert!(result.error.contains(why), "{result:?}");
        assert!(!fake.told().asked.iter().any(|(method, path, _)| method == "POST" && path.ends_with("dns_records")));
    }
    Ok(())
}

#[test]
fn a_zone_cloudflare_shows_a_certificate_late_for_gets_none() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    fake.told().slow = usize::MAX;
    let before = state(&control, &fake)?;
    let result = publish(&control, &asked())?;
    assert!(result.error.contains("has not begun to show"), "{result:?}");
    assert_eq!(state(&control, &fake)?, before);
    Ok(())
}

#[test]
fn a_zone_is_whose_servers_it_has() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    let of = |host: &str| block_on(control.zone_of(host));
    let ours = of("app.example.com");
    assert_eq!((ours.zone_id.as_str(), ours.ssl_mode.as_str()), ("z1", "strict"));
    fake.told().status = Some("pending".into());
    let theirs = of("app.example.com");
    assert!(theirs.zone_id.is_empty() && theirs.provider == v1::DnsProvider::Cloudflare, "{theirs:?}");
    assert!(theirs.evidence.contains("is pending") && theirs.evidence.contains("are Cloudflare's, but"), "{theirs:?}");
    for (servers, provider) in
        [(&["ada.ns.cloudflare.com", "ns1.elsewhere.example"][..], v1::DnsProvider::Other), (&[][..], v1::DnsProvider::Unknown)]
    {
        control.services_at.lock().unwrap_or_else(PoisonError::into_inner).resolver = Some(name_server(servers, "")?);
        assert_eq!(of("app.example.com").provider, provider);
    }
    Ok(())
}

#[test]
fn the_certificate_another_gateway_gave_the_zone_stays() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    let other = control.clone();
    let happens = move || {
        let mut held = ManagedCertificate {
            id: "origin-pull-z1".into(),
            provider_id: "theirs".into(),
            issuer: "gateon_origin_pull".into(),
            ..ManagedCertificate::default()
        };
        let _ = other.trust().and_then(|trust| trust.add_managed(&mut held));
    };
    *fake.meanwhile.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(happens));
    assert!(publish(&control, &asked())?.ok);
    assert!(fake.told().given.is_empty());
    assert_eq!(control.trust()?.managed("origin-pull-z1")?.unwrap_or_default().provider_id, "theirs");
    Ok(())
}

#[test]
fn a_certificate_is_read_before_it_is_kept() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    let before = state(&control, &fake)?;
    fake.told().is_garbled = true;
    let asked = PublishRequest { allow_any_source: true, ..asked() };
    assert!(!publish(&control, &asked)?.ok);
    assert_eq!(state(&control, &fake)?, before, "what cannot be read is revoked");
    fake.told().is_garbled = false;
    fake.told().days = Some(6);
    assert!(publish(&control, &asked)?.ok);
    let held = control.trust()?.all_managed(0, 10)?.0.into_iter().next().unwrap_or_default();
    assert_eq!((held.not_after - held.renew_after + 43_200) / 86_400, 2, "a short one is renewed with a third of it to go");
    Ok(())
}

#[test]
fn nobody_is_asked_to_sign_what_there_is_no_time_for() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway_with(&dir, true, Duration::ZERO)?;
    let result = publish(&control, &asked())?;
    assert!(!result.ok && result.error.contains("too long"), "{result:?}");
    assert!(!fake.told().asked.iter().any(|(method, ..)| method == "POST"), "{:?}", fake.told().asked);
    Ok(())
}

#[test]
fn a_certificate_another_route_has_stays() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let (control, fake) = gateway(&dir, true)?;
    control.save_object(super::object_tests::service("app", "http://10.0.0.7:80"), true)?;
    let first = certified(&control, "r", "app.example.com", Source::CloudflareOriginCa)?;
    control.save_object(v1::Route { id: "s".into(), ..first }, true)?;
    let signed = fake.told().signed.clone();
    certified(&control, "r", "new.example.com", Source::CloudflareOriginCa)?;
    assert!(signed.keys().all(|id| fake.told().signed.contains_key(id)));
    assert_eq!(control.trust()?.all_managed(0, 10)?.0.len(), 2);
    Ok(())
}
