// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the dashboard is told of the requests.

use std::net::SocketAddr;
use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::v1;

use super::tests::{Around, Set, ask, with_all, with_env};
use crate::usecase::{Control, Note};

const ATTACK: &str = "GET /r/a?id=1%27%20UNION%20SELECT%20password%20FROM%20users--";
const CARD: &str = "4111 1111 1111 1111";

/// Sends these through a gateway that has such middlewares, and gives what
/// was found, in the order of its kinds.
fn found(middlewares: &[Set<'_>], count: usize, asks: &[(&str, &str)]) -> Result<Vec<v1::Anomaly>> {
    let mut all = Vec::new();
    with_all(
        |_| Ok(()),
        middlewares,
        async |to, Around { control, origin, .. }| {
            *origin.given.borrow_mut() = Some((vec![("content-type", "text/plain")], vec![format!("card {CARD}").into_bytes()]));
            all = gathered(to, &control, count, asks).await?;
            Ok(())
        },
    )?;
    all.sort_by(|one, other| one.r#type.cmp(&other.r#type));
    Ok(all)
}

async fn gathered(to: SocketAddr, control: &Control, count: usize, asks: &[(&str, &str)]) -> Result<Vec<v1::Anomaly>> {
    for (head, body) in asks {
        let _ = ask(to, &format!("{head}\nX-Forwarded-For: 11.0.0.1"), body).await?;
    }
    // A request is written down once its answer has left.
    for _ in 0..200 {
        control.tend_threats()?;
        let found = control.findings(&v1::ListSecurityThreatsRequest::default())?.threats;
        if found.len() >= count {
            return Ok(found);
        }
        kinetio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(Vec::new())
}

/// The kind, what was done and who it was of each.
fn told(found: &[v1::Anomaly]) -> Vec<(&str, &str, &str)> {
    found.iter().map(|one| (one.r#type.as_str(), one.action_taken.as_str(), one.source.as_str())).collect()
}

#[test]
fn an_attack_is_told_with_all_that_helps_to_judge_it() -> Result<()> {
    let wall: Set<'_> = ("wall", "waf", &[("origins", "a.example")]);
    let attack = format!("{ATTACK}&token=s3cr3t\nUser-Agent: some agent\nAuthorization: Basic YTpi");
    let all = found(&[wall], 1, &[(&attack, ""), (&attack, ""), ("GET /r/a", "")])?;
    let one = all.first().filter(|_| all.len() == 1).cloned().unwrap_or_default();
    assert_eq!((one.r#type.as_str(), one.action_taken.as_str(), one.mitigated), ("waf_blocked", "blocked", true));
    assert_eq!((one.source.as_str(), one.route_id.as_str(), one.occurrences), ("11.0.0.1", "r", 2));
    assert_eq!((one.http_method.as_str(), one.user_agent.as_str(), one.category.as_str()), ("GET", "some agent", "sqli"));
    assert!(one.request_uri.starts_with("/r/a?id=1%27%20UNION") && one.request_uri.ends_with("&token=[REDACTED]"), "{one:?}");
    assert!(one.request_headers.contains("host: a.example") || one.request_headers.contains("Host: a.example"), "{one:?}");
    assert!(!format!("{one:?}").contains("YTpi") && one.ja4h.starts_with("ge11nn"), "{one:?}");
    assert!(one.triggered_rules == "[2010]" && one.description.ends_with(" in REQUEST_URI"), "{one:?}");
    assert!(one.recommendation.starts_with("Rule ") || one.recommendation.starts_with("No single rule"), "{one:?}");
    assert!(one.severity == "critical" || one.severity == "high", "{one:?}");
    Ok(())
}

#[test]
fn what_is_only_watched_is_told_once_and_is_no_refusal() -> Result<()> {
    let wall: Set<'_> = ("wall", "waf", &[("audit_only", "true"), ("origins", "a.example")]);
    let form = "POST /r/a?id=1%27%20UNION%20SELECT%20password%20FROM%20users--\nContent-Type: application/x-www-form-urlencoded";
    let all = found(&[wall, ("sql", "sqli_recognition", &[])], 2, &[(form, "a=1' UNION SELECT password FROM users--")])?;
    assert_eq!(told(&all), [("sqli_detected", "detected", "11.0.0.1"), ("waf_detected", "detected", "11.0.0.1")]);
    assert!(all.iter().all(|one| one.occurrences == 1 && !one.mitigated), "{all:?}");
    Ok(())
}

#[test]
fn what_the_backend_sends_is_held_against_nobody_who_asked() -> Result<()> {
    for (action, done) in [("redact", "redacted"), ("block", "blocked"), ("audit", "detected")] {
        let wall: Set<'_> = ("wall", "waf", &[("dlp", "true"), ("dlp_action", action), ("origins", "a.example")]);
        let all = found(&[wall], 1, &[("GET /r/a", "")])?;
        assert_eq!(told(&all), [("data_exposure", done, "")]);
        assert!(all.iter().all(|one| one.description.contains("11.0.0.1") && one.category == "dlp"), "{all:?}");
        assert!(!format!("{all:?}").contains(CARD), "{all:?}");
    }
    Ok(())
}

#[test]
fn whoever_is_turned_away_is_told_of_with_the_reason() -> Result<()> {
    let bait: Set<'_> = ("bait", "honeypot", &[("paths", "/r/admin")]);
    let all = found(&[bait], 2, &[("GET /r/admin", ""), ("GET /r/a", ""), ("GET /r/b", "")])?;
    assert_eq!(told(&all), [("honeypot_triggered", "blocked", "11.0.0.1"), ("ip_mitigation", "blocked", "11.0.0.1")]);
    assert_eq!(all.iter().map(|one| one.occurrences).collect::<Vec<_>>(), [1, 2]);

    let few: Set<'_> = ("few", "ratelimit", &[("requests_per_minute", "1"), ("burst", "1")]);
    assert_eq!(told(&found(&[few], 1, &[("GET /r/a", ""); 3])?), [("rate_limit", "blocked", "11.0.0.1")]);

    let bots: Set<'_> = ("bots", "bot_management", &[("ai_agents", "refuse")]);
    let crawler = "GET /r/a\nUser-Agent: Mozilla/5.0 (compatible; GPTBot/1.2)";
    assert_eq!(told(&found(&[bots], 1, &[(crawler, "")])?), [("bot_detected", "blocked", "11.0.0.1")]);

    let up: Set<'_> = ("up", "file_security", &[("blocked_mime_types", "application/x-msdownload")]);
    let upload = "POST /r/a\nContent-Type: multipart/form-data; boundary=b";
    let eicar = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.exe\"\r\n\r\nMZ\u{1}\u{0}\r\n--b--\r\n";
    let all = found(&[up], 1, &[(upload, eicar)])?;
    assert!(all.iter().all(|one| one.action_taken == "blocked" && one.r#type.starts_with("file_")) && all.len() == 1, "{all:?}");
    Ok(())
}

#[test]
fn a_page_of_another_site_is_told_of_and_one_of_this_is_not() -> Result<()> {
    let cors: Set<'_> = ("cors", "cors", &[("allowed_origins", "https://good"), ("allowed_methods", "GET")]);
    let from = |origin: &str| format!("GET /r/a\nOrigin: {origin}");
    let all = found(&[cors], 1, &[(&from("https://a.example"), ""), (&from("https://good"), ""), (&from("https://bad"), "")])?;
    assert_eq!(told(&all), [("cors_violation", "detected", "11.0.0.1")]);
    assert!(all.iter().all(|one| one.description.contains("https://bad") && one.occurrences == 1), "{all:?}");
    Ok(())
}

/// What a proxy saw of a client's TLS.
const TLS: &str = "t13d1516h2_8daaf6152771_b0da82dd1658";

#[test]
fn what_a_trusted_proxy_saw_of_the_tls_tells_clients_apart() -> Result<()> {
    let bait: Set<'_> = ("bait", "honeypot", &[("paths", "/r/admin")]);
    for (said, known) in [
        (format!("X-JA4-Fingerprint: {TLS}"), TLS),
        ("X-JA4-Fingerprint: whoever".into(), ""),
        (format!("X-JA4-Fingerprint: {TLS}\nX-JA4-Fingerprint: {TLS}"), ""),
    ] {
        with_all(
            |_| Ok(()),
            &[bait],
            async |to, around| {
                let all = gathered(to, &around.control, 1, &[(&format!("GET /r/admin\n{said}"), "")]).await?;
                let one = all.first().cloned().unwrap_or_default();
                assert_eq!((one.ja4.as_str(), one.ja4h.as_str()), (known, "ge11nn0000_e3b0c44298fc"), "{said}");
                assert!(one.ja4plus.starts_with(known) && one.ja4plus.ends_with(&one.ja4h), "{}", one.ja4plus);
                Ok(())
            },
        )?;
    }
    // Who is not trusted would choose who they are.
    with_env(
        |env| env.trusted_proxies.clear(),
        |_| Ok(()),
        &[bait],
        async |to, around| {
            let all = gathered(to, &around.control, 1, &[(&format!("GET /r/admin\nX-JA4-Fingerprint: {TLS}"), "")]).await?;
            assert!(all.first().is_some_and(|one| one.ja4.is_empty() && one.ja4plus == one.ja4h), "{all:?}");
            Ok(())
        },
    )
}

#[test]
fn a_limit_is_for_one_build_on_one_network() -> Result<()> {
    for (strategy, is_by_tls) in [("ja4h", false), ("fingerprint", true)] {
        let few: Set<'_> = ("few", "ratelimit", &[("requests_per_minute", "1"), ("burst", "1"), ("strategy", strategy)]);
        with_all(
            |_| Ok(()),
            &[few],
            async |to, _| {
                let passes = async |from: &str, rest: &str| {
                    let (head, _) = ask(to, &format!("GET /r/a\nX-Forwarded-For: {from}{rest}"), "").await?;
                    Ok::<_, Error>(!head.starts_with("http/1.1 429"))
                };
                assert!(passes("203.0.113.7", "").await?);
                // What a client can leave out or add gives it nothing more.
                assert!(!passes("203.0.113.8", "\nReferer: /\nCookie: a=b").await?, "{strategy}");
                assert!(passes("203.0.114.8", "").await?, "{strategy}: another network");
                assert!(passes("203.0.113.7", "\nUser-Agent: x").await?, "{strategy}: another build");
                let other = format!("\nX-JA4-Fingerprint: {TLS}");
                assert_eq!(passes("203.0.113.7", &other).await?, is_by_tls, "{strategy}: other TLS");
                assert!(!passes("203.0.113.7", &format!("{other}\nUser-Agent: x")).await?, "{strategy}: the same TLS");
                Ok(())
            },
        )?;
    }
    Ok(())
}

#[test]
fn cloudflare_says_who_the_client_is_once_the_settings_believe_it() -> Result<()> {
    with_all(
        |_| Ok(()),
        &[],
        async |to, Around { origin, control, .. }| {
            let seen = async |hops: &str| -> Result<String> {
                ask(to, &format!("GET /r/a\nX-Forwarded-For: {hops}\nCF-Connecting-IP: 11.0.0.7"), "").await?;
                let shown = origin.shown.borrow().to_ascii_lowercase();
                Ok(shown.lines().find_map(|line| line.strip_prefix("x-real-ip:")).unwrap_or_default().trim().to_owned())
            };
            assert_eq!(seen("11.0.0.7, 104.16.0.1").await?, "104.16.0.1");
            let waf = v1::WafConfig { trust_cloudflare_headers: true, ..v1::WafConfig::default() };
            let config = v1::GlobalConfig { waf: Some(waf), ..v1::GlobalConfig::clone(&control.config()) };
            let ip = std::net::Ipv4Addr::LOCALHOST.into();
            let note = Note { who: "a".into(), ip, action: "update", resource: "settings", details: String::new() };
            control.save_settings(config, true, note)?;
            assert_eq!(seen("11.0.0.7, 104.16.0.1").await?, "11.0.0.7");
            assert_eq!(seen("104.16.0.1, 203.0.113.9").await?, "203.0.113.9", "that one did not come through Cloudflare");
            Ok(())
        },
    )
}
