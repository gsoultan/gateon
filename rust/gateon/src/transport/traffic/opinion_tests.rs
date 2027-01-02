// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Others are asked about whoever did something here, and about nobody else.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use beerus::Result;
use gateon_proto::v1;
use kinetio::net::TcpListener;
use kinetio_http::{Config, CoreServer, Request, Response, Service, StatusCode};

use super::feed_tests::before;
use super::tests::{Around, ask, with_env};
use crate::domain::network::Network;
use crate::usecase::{Control, Note};

/// Answers as the providers do, and keeps what it was asked.
#[derive(Clone, Default)]
struct Providers {
    asked: Rc<RefCell<Vec<String>>>,
}

impl Providers {
    /// What was asked since the last time.
    fn asked(&self) -> Vec<String> {
        self.asked.take()
    }
}

impl Service for Providers {
    async fn call(&self, req: Request<'_>) -> Response {
        let key = ["key", "x-apikey", "x-otx-api-key"].iter().find_map(|name| req.headers().get(name));
        let (key, target) = (String::from_utf8_lossy(key.unwrap_or_default()).into_owned(), req.target().to_owned());
        self.asked.borrow_mut().push(format!("{key} {target}"));
        match key.as_str() {
            "sure" => Response::text("{\"data\":{\"abuseConfidenceScore\":87}}"),
            "engines" => Response::text(
                "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":30,\"harmless\":30,\"undetected\":9}}}}",
            ),
            "unknown" => Response::new(StatusCode::NOT_FOUND),
            "html" => Response::text("<html>"),
            _ => Response::new(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "7200"),
        }
    }
}

/// Chooses whom to ask: of which kind, with which key, and how sure they have
/// to be.
fn set(control: &Control, all: &[(&str, &str, i32)]) -> Result<()> {
    let one = |(n, (kind, key, enough)): (usize, &(&str, &str, i32))| v1::IPReputationIntegration {
        id: n.to_string(),
        r#type: (*kind).to_owned(),
        api_key: (*key).to_owned(),
        enabled: true,
        confidence_threshold: *enough,
        ..<_>::default()
    };
    let integrations = all.iter().enumerate().map(one).collect();
    let of = v1::IPReputationConfig { enabled: true, integrations, ..<_>::default() };
    let advanced = Some(v1::SecurityAdvancedConfig { ip_reputation: Some(of), ..<_>::default() });
    let note =
        Note { who: "a".into(), ip: [127, 0, 0, 1].into(), action: "update", resource: "settings", details: String::new() };
    control.save_settings(v1::GlobalConfig { security_advanced: advanced, ..v1::GlobalConfig::default() }, true, note)
}

/// Runs `test` with providers that are asked instead of the real ones.
fn with_providers(test: impl AsyncFnOnce(SocketAddr, &Arc<Control>, &Providers) -> Result<()>) -> Result<()> {
    let allowed = |env: &mut crate::config::Env| env.never_blocked.extend(Network::parse("11.0.0.8"));
    let trap = [("bait", "honeypot", [("paths", "/r/admin")].as_slice())];
    with_env(
        allowed,
        |_| Ok(()),
        &trap,
        async |to, Around { control, .. }| {
            let (providers, listener) = (Providers::default(), TcpListener::bind("127.0.0.1:0")?);
            control.set_opinions(&format!("http://{}", listener.local_addr()?));
            let of = providers.clone();
            let served =
                kinetio::spawn(async move { drop(CoreServer::new(of, Config::default()).listen(listener).serve().await) });
            let done = test(to, &control, &providers).await;
            served.abort();
            done
        },
    )
}

/// What the providers were sure of: of whom, and how sure.
fn hits(control: &Control) -> Result<Vec<(String, f64, String)>> {
    control.tend_threats()?;
    let all = control.findings(&v1::ListSecurityThreatsRequest::default())?.threats;
    Ok(all.into_iter().filter(|one| one.r#type == "reputation_hit").map(|one| (one.source, one.score, one.severity)).collect())
}

#[test]
fn who_did_something_is_asked_about_once() -> Result<()> {
    with_providers(async |to, control, providers| {
        set(control, &[("abuseipdb", "sure", 50), ("virustotal", "engines", 0), ("alienvault", "unknown", 0)])?;
        // Nothing is found of the first; the others are not on the Internet,
        // or the operator knows them, or nothing is held against them.
        ask(to, "GET /r/a\nX-Forwarded-For: 11.0.0.6", "").await?;
        before(control, [10, 0, 0, 1], 70.0);
        before(control, [11, 0, 0, 8], 70.0);
        before(control, [11, 0, 0, 9], 0.0);
        control.ask_around().await;
        assert_eq!(providers.asked(), [""; 0]);
        ask(to, "GET /r/admin\nX-Forwarded-For: 11.0.0.7", "").await?;
        control.ask_around().await;
        let expected = [
            "sure /api/v2/check?ipAddress=11.0.0.7&maxAgeInDays=90",
            "engines /api/v3/ip_addresses/11.0.0.7",
            "unknown /api/v1/indicators/IPv4/11.0.0.7/general",
        ];
        assert_eq!(providers.asked(), expected);
        assert_eq!(hits(control)?, [("11.0.0.7".to_owned(), 87.0, "high".to_owned())]);
        before(control, [11, 0, 0, 7], 70.0);
        control.ask_around().await;
        assert_eq!(providers.asked(), [""; 0], "that is known");
        // What they say counts against the client.
        before(control, [11, 0, 0, 10], 70.0);
        control.ask_around().await;
        assert_eq!(providers.asked().len(), 3, "who does not know somebody has answered too");
        let threat = control.threat([11, 0, 0, 10].into());
        assert!((43.0..=44.0).contains(&threat), "{threat}");
        Ok(())
    })
}

#[test]
fn who_is_not_sure_enough_or_does_not_answer_counts_for_nothing() -> Result<()> {
    with_providers(async |_, control, providers| {
        set(control, &[("abuseipdb", "sure", 87), ("virustotal", "busy", 0), ("alienvault", "html", 0)])?;
        before(control, [11, 0, 0, 1], 70.0);
        before(control, [11, 0, 0, 2], 70.0);
        control.ask_around().await;
        assert_eq!(providers.asked().len(), 3);
        // Who did not answer is left alone, as long as they say.
        let log = control.log_since(&mut 0).concat();
        assert!(log.contains("VirusTotal") && log.contains("7200") && log.contains("status 429"), "{log}");
        control.ask_around().await;
        assert_eq!(providers.asked(), ["sure /api/v2/check?ipAddress=11.0.0.2&maxAgeInDays=90"]);
        assert!(hits(control)?.is_empty() && control.threat([11, 0, 0, 1].into()) == 0.0);
        assert!(set(control, &[("other", "key", 0)]).is_err(), "nobody is called so");
        // As long as nobody answers they wait.
        set(control, &[("virustotal", "busy", 0)])?;
        before(control, [11, 0, 0, 3], 70.0);
        control.ask_around().await;
        assert_eq!(providers.asked(), [""; 0]);
        set(control, &[("virustotal", "engines", 0)])?;
        control.ask_around().await;
        assert_eq!(providers.asked(), ["engines /api/v3/ip_addresses/11.0.0.3"]);
        assert_eq!(hits(control)?, [("11.0.0.3".to_owned(), 50.0, "medium".to_owned())]);
        // Who wants nobody asked any more is obeyed, whoever waits.
        before(control, [11, 0, 0, 4], 70.0);
        for all in [[].as_slice(), &[("virustotal", "engines", 0)]] {
            set(control, all)?;
            control.ask_around().await;
        }
        assert_eq!(providers.asked(), [""; 0]);
        Ok(())
    })
}
