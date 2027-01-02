// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What becomes of whoever looks for a way in, and of programs.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use beerus::Result;
use gateon_proto::v1;

use super::tests::{Around, Set, ask, ask_exactly, with_all};
use crate::domain::fail::invalid;
use crate::usecase::{Control, Fault, Note, is_worked};

const CHROME: &str = "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36";

fn client(n: u8) -> String {
    format!("X-Forwarded-For: 203.0.113.{n}")
}

fn ip(n: u8) -> IpAddr {
    IpAddr::from([203, 0, 113, n])
}

async fn status(to: SocketAddr, head: &str) -> Result<String> {
    Ok(ask(to, head, "").await?.0.get(9..12).unwrap_or_default().to_owned())
}

fn nothing(_: &Control) -> Result<()> {
    Ok(())
}

fn advanced(control: &Control, change: impl FnOnce(&mut v1::SecurityAdvancedConfig)) -> Result<()> {
    let mut config = (*control.config()).clone();
    let note = Note { who: "root".into(), ip: ip(0), action: "update", resource: "settings", details: String::new() };
    change(config.security_advanced.get_or_insert_default());
    control.save_settings(config, true, note)
}

/// The value of a header, which is named in small letters.
fn header<'a>(head: &'a str, name: &str) -> &'a str {
    let value = head.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(':'));
    value.unwrap_or_default().trim()
}

fn work(of: impl Fn(u32) -> String, bits: u32) -> Result<(u32, String)> {
    let found = (0..u32::MAX).map(|n| (n, is_worked(&of(n), bits))).find(|(_, (is_enough, _))| *is_enough);
    found.map(|(n, (_, hash))| (n, hash)).ok_or_else(|| invalid("there is no answer"))
}

#[test]
fn who_walks_into_a_trap_is_turned_away_everywhere() -> Result<()> {
    with_all(nothing, &[("bait", "honeypot", &[("paths", "/r/admin")])], async |to, Around { origin, control, .. }| {
        for (n, trap) in [(1, "/.env"), (2, "/.git/config"), (3, "/r/admin/x"), (4, "/%2eenv")] {
            let of = client(n);
            assert_eq!(status(to, &format!("GET /r/a\n{of}")).await?, "200");
            assert_eq!(status(to, &format!("GET {trap}\n{of}")).await?, "403", "{trap}");
            assert_eq!(status(to, &format!("GET /r/a\n{of}")).await?, "403", "{trap}");
        }
        assert!(!origin.shown.borrow().contains("203.0.113.1,"));
        // Another page had the browser of somebody ask for it.
        let led = format!("{}\nSec-Fetch-Site: cross-site\nSec-Fetch-Mode: no-cors\nSec-Fetch-Dest: image", client(5));
        assert_eq!(status(to, &format!("GET /.env\n{led}")).await?, "403");
        assert_eq!(status(to, &format!("GET /r/a\n{}", client(5))).await?, "200");
        // Nor is this host itself ever turned away.
        assert_eq!((status(to, "GET /.env").await?, status(to, "GET /r/a").await?), ("403".into(), "200".into()));
        // An operator lets somebody back in.
        control.ban(ip(6));
        assert_eq!(status(to, &format!("GET /r/a\n{}", client(6))).await?, "403");
        assert!(control.threat(ip(6)) > 99.0 && control.threat(ip(7)) == 0.0);
        Ok(())
    })
}

#[test]
fn decoys_are_in_pages_and_nobody_sees_them() -> Result<()> {
    let config: &[(&str, &str)] = &[
        ("honeypot_paths", "/r/trap"),
        ("invisible_link_paths", "/r/hidden"),
        ("canary_header", "X-Internal"),
        ("canary_token", "k3y"),
    ];
    with_all(nothing, &[("decoy", "deception", config)], async |to, Around { origin, control, .. }| {
        let page = format!("GET /r/page\nAccept: text/html\nAccept-Encoding: gzip\n{}", client(1));
        let (head, text) = ask(to, &page, "").await?;
        let text = String::from_utf8_lossy(&text);
        assert!(text.contains("</html><a href=\"/r/hidden\""), "{text}");
        assert!(head.contains("x-internal: k3y") && !head.contains("etag"), "{head}");
        assert_eq!(header(&head, "content-length"), text.len().to_string());
        assert!(!origin.shown.borrow().contains("accept-encoding"));
        let (_, text) = ask(to, &format!("GET /r/source\nAccept: text/html\n{}", client(1)), "").await?;
        assert!(!String::from_utf8_lossy(&text).contains("hidden"), "a text is no page");
        for (n, head) in [(2, "GET /r/trap"), (3, "GET /r/hidden"), (4, "GET /r/a\nX-Internal: k3y")] {
            assert_eq!(status(to, &format!("{head}\n{}", client(n))).await?, "403", "{head}");
            assert!(control.threat(ip(n)) >= 50.0 && !control.is_banned(ip(n)), "{head}");
        }
        Ok(())
    })
}

#[test]
fn the_gateways_own_decoys_are_on_every_route() -> Result<()> {
    let set = |control: &Control| {
        advanced(control, |all| {
            all.deception = Some(v1::DeceptionConfig {
                enabled: true,
                honeypot_paths: vec!["/r/mine".into()],
                inject_invisible_links: true,
                canary_header: "X-Internal".into(),
                canary_token: "k3y".into(),
                ..v1::DeceptionConfig::default()
            });
        })
    };
    with_all(set, &[], async |to, _| {
        let page = format!("GET /r/page\nAccept: text/html\n{}", client(1));
        let (head, text) = ask(to, &page, "").await?;
        let text = String::from_utf8_lossy(&text).into_owned();
        assert!(head.contains("x-internal: k3y"), "{head}");
        let link = text.split_once("href=\"").and_then(|(_, rest)| rest.split('"').next()).unwrap_or_default();
        assert!(link.starts_with("/_gateon_trap_"), "{text}");
        for (n, path) in [(2, link), (3, "/r/mine")] {
            assert_eq!(status(to, &format!("GET {path}\n{}", client(n))).await?, "403", "{path}");
            assert_eq!(status(to, &format!("GET /r/a\n{}", client(n))).await?, "403", "{path}");
        }
        Ok(())
    })
}

#[test]
fn a_threat_has_to_wait_and_to_work() -> Result<()> {
    let set = |control: &Control| {
        advanced(control, |all| {
            let (delay_base_ms, delay_max_ms) = (150, 200);
            all.tarpit = Some(v1::TarpitConfig { enabled: true, delay_base_ms, delay_max_ms, score_threshold: 10.0 });
            all.pow = Some(v1::PowConfig { enabled: true, difficulty: 2, score_threshold: 50.0, ..v1::PowConfig::default() });
        })
    };
    with_all(set, &[], async |to, Around { control, .. }| {
        let took = async |n: u8| -> Result<(Duration, String)> {
            let began = Instant::now();
            let status = status(to, &format!("GET /r/a\n{}", client(n))).await?;
            Ok((began.elapsed(), status))
        };
        assert!(took(1).await?.0 < Duration::from_millis(150));
        control.fault(ip(1), Fault::Attack, 15.0);
        let (waited, said) = took(1).await?;
        assert!(waited >= Duration::from_millis(150) && said == "200", "{waited:?} {said}");
        control.fault(ip(2), Fault::Attack, 90.0);
        let of = client(2);
        let (head, text) = ask_exactly(to, &format!("GET /r/a\n{of}\nAccept: application/json"), "").await?;
        assert!(head.starts_with("HTTP/1.1 429") && String::from_utf8_lossy(&text).contains("proof_of_work_required"), "{head}");
        let question = header(&head, "x-gateon-pow-id");
        let (n, hash) = work(|n| format!("{question}{n}"), 8)?;
        let answer = |n: u32, of: &str| {
            format!("GET /r/a\n{of}\nX-Gateon-Pow-ID: {question}\nX-Gateon-Pow-Nonce: {n}\nX-Gateon-Pow-Solution: {hash}")
        };
        assert_eq!(status(to, &answer(n + 1, &of)).await?, "429");
        control.fault(ip(3), Fault::Attack, 90.0);
        assert_eq!(status(to, &answer(n, &client(3))).await?, "429", "it is somebody else's question");
        let (head, _) = ask_exactly(to, &answer(n, &of), "").await?;
        let pass = header(&head, "set-cookie").split(';').next().unwrap_or_default();
        assert!(head.starts_with("HTTP/1.1 200") && pass.starts_with("gateon_pow_"), "{head}");
        assert_eq!(status(to, &format!("GET /r/a\n{of}\nCookie: {pass}")).await?, "200");
        assert_eq!(status(to, &format!("GET /r/a\n{}\nCookie: {pass}", client(3))).await?, "429");
        let (_, page) = ask(to, &format!("GET /r/a\n{of}\nAccept: text/html"), "").await?;
        let page = String::from_utf8_lossy(&page);
        assert!(page.contains("\"pow\"") && !page.contains("{{"), "{page}");
        Ok(())
    })
}

#[test]
fn what_cannot_be_put_in_force_is_not_saved() -> Result<()> {
    let set = |control: &Control| {
        let entropy = |threshold| Some(v1::EntropyConfig { enabled: true, threshold });
        assert!(advanced(control, |all| all.entropy = entropy(80.0)).is_err());
        advanced(control, |all| all.entropy = entropy(7.9))
    };
    with_all(set, &[], async |to, _| {
        assert_eq!(status(to, "GET /r/a").await?, "200");
        Ok(())
    })
}

#[test]
fn a_browser_shows_that_it_is_one() -> Result<()> {
    let guard: Set<'_> = ("bots", "bot_management", &[("enable_js_challenge", "true"), ("secret_key", "s")]);
    with_all(nothing, &[guard], async |to, Around { origin, .. }| {
        let of = format!("{}\n{CHROME}", client(1));
        let (head, page) = ask(to, &format!("GET /r/a\n{of}"), "").await?;
        let page = String::from_utf8_lossy(&page);
        assert!(head.starts_with("http/1.1 403") && head.contains("script-src 'nonce-") && !page.contains("{{"), "{head} {page}");
        let question = page.split('"').find(|part| part.split('.').count() == 2 && part.len() > 60).unwrap_or_default();
        assert!(!question.is_empty(), "{page}");
        let answer = |n: u32, of: &str| {
            format!(
                "GET /r/a\n{of}\nX-Gateon-Challenge: answer\nX-Gateon-Challenge-ID: {question}\nX-Gateon-Challenge-Nonce: {n}"
            )
        };
        let (n, _) = work(|n| format!("{question}:{n}"), 18)?;
        assert_eq!(status(to, &answer(n + 1, &of)).await?, "403");
        assert_eq!(status(to, &answer(n, &format!("{}\n{CHROME}", client(2)))).await?, "403");
        let (head, _) = ask_exactly(to, &answer(n, &of), "").await?;
        let pass = header(&head, "set-cookie").split(';').next().unwrap_or_default();
        assert!(head.starts_with("HTTP/1.1 204") && pass.starts_with("gateon_bot_"), "{head}");
        assert_eq!(*origin.shown.borrow(), "", "nothing of that is the backend's");
        assert_eq!(status(to, &format!("GET /r/a\n{of}\nCookie: {pass}")).await?, "200");
        assert_eq!(status(to, &format!("GET /r/a\n{of}\nCookie: {pass}\nX-Gateon-Challenge: check")).await?, "204");
        for other in [format!("{}\n{CHROME}", client(2)), format!("{}\nUser-Agent: curl", client(1))] {
            assert_eq!(status(to, &format!("GET /r/a\n{other}\nCookie: {pass}")).await?, "403", "{other}");
        }
        Ok(())
    })
}

#[test]
fn a_crawler_is_kept_out_or_led_astray() -> Result<()> {
    let bot = "User-Agent: Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)";
    with_all(nothing, &[("bots", "bot_management", &[("ai_agents", "refuse")])], async |to, _| {
        assert_eq!(status(to, &format!("GET /r/a\n{}\n{bot}", client(1))).await?, "403");
        assert_eq!(status(to, &format!("OPTIONS /r/a\n{}\n{bot}", client(1))).await?, "403");
        assert_eq!(status(to, &format!("GET /r/a\n{}\n{CHROME}", client(1))).await?, "200");
        Ok(())
    })
}

#[test]
fn a_person_says_so_themselves() -> Result<()> {
    let verifier = super::asking_tests::Provider::new()?;
    let at = verifier.url("/siteverify");
    let set = move |control: &Control| {
        control.set_turnstile(&at);
        Ok(())
    };
    with_all(set, &[("human", "turnstile", &[("secret", "s")])], async |to, _| {
        let form = "POST /r/a\nContent-Type: application/x-www-form-urlencoded";
        let parts = "POST /r/a\nContent-Type: multipart/form-data; boundary=x";
        let part = "--x\r\nContent-Disposition: form-data; name=\"cf-turnstile-response\"\r\n\r\ngood\r\n--x--\r\n";
        let code = async |head: &str, body: &str| -> Result<String> {
            Ok(ask(to, head, body).await?.0.get(9..12).unwrap_or_default().to_owned())
        };
        assert_eq!(code("POST /r/a\nCF-Turnstile-Response: good", "").await?, "502", "nobody is there to say");
        verifier
            .while_it_runs(async || {
                assert_eq!(code("GET /r/a", "").await?, "200");
                assert_eq!(code("POST /r/a\nCF-Turnstile-Response: good", "x").await?, "200");
                assert_eq!(code("POST /r/a\nCF-Turnstile-Response: bad", "x").await?, "400");
                assert_eq!(code("POST /r/a", "x").await?, "400");
                assert_eq!(code(form, "a=b&cf-turnstile-response=good").await?, "200");
                assert_eq!(code(form, "a=b").await?, "400");
                assert_eq!(code(parts, part).await?, "200");
                Ok(())
            })
            .await
    })
}

#[test]
fn who_is_blocked_in_the_dashboard_does_not_get_through() -> Result<()> {
    let block = |source: &str| v1::MitigateThreatRequest { source: source.into(), ..v1::MitigateThreatRequest::default() };
    let lift = |source: &str| v1::RemoveMitigatedThreatRequest { source: source.into(), ..<_>::default() };
    with_all(nothing, &[], async |to, Around { origin, control, .. }| {
        let other = "X-Forwarded-For: 198.51.100.1";
        // What the backend is shown is what an operator blocks.
        assert_eq!(status(to, &format!("GET /r/a\n{CHROME}\n{}", client(1))).await?, "200");
        let shown = origin.shown.borrow().clone();
        let build = format!("{}|203.0.113.0/24", header(&shown, "x-gateon-ja4"));
        for (source, hit, missed) in [
            ("203.0.113.1", client(1), client(2)),
            (build.as_str(), format!("{CHROME}\n{}", client(3)), format!("{CHROME}\n{other}")),
            (build.as_str(), format!("Referer: https://a.b\n{CHROME}\n{}", client(3)), client(3)),
        ] {
            assert!(control.block(&block(source))?.success);
            assert_eq!(status(to, &format!("GET /r/a\n{hit}")).await?, "403", "{source}");
            assert_eq!(status(to, &format!("GET /r/a\n{missed}")).await?, "200", "{source}");
            assert!(control.lift_block(&lift(source))?.success);
            assert_eq!(status(to, &format!("GET /r/a\n{hit}")).await?, "200", "{source}");
        }
        Ok(())
    })
}
