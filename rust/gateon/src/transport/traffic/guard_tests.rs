// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Requests that have to show something before they get through.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use beerus::Result;
use data_encoding::{BASE64, HEXLOWER};

use super::tests::{Around, Set, ask, with, with_all};
use crate::data::places::tests::paris_and_jakarta;
use crate::domain::jwt::tests::signed;
use crate::usecase::Control;
use crate::usecase::settings_tests::note;

const KEY: &str = "0123456789abcdef0123456789abcdef";
const HEAD: &str = r#"{"alg":"HS256"}"#;

/// The number of the answer, and its text.
async fn say(to: SocketAddr, head: &str, body: &str) -> Result<(String, String)> {
    let (head, text) = ask(to, head, body).await?;
    Ok((head.get(9..12).unwrap_or_default().to_owned(), String::from_utf8_lossy(&text).into_owned()))
}

#[test]
fn a_token_opens_a_route_and_the_backend_learns_whose_it_is() -> Result<()> {
    let config = [
        ("type", "jwt"),
        ("secret", KEY),
        ("issuer", "me"),
        ("audience", "shop"),
        ("required_scopes", "read"),
        ("map_claim_sub", "X-User"),
        ("map_claim_level", "X-Level"),
    ];
    let token = |claims: &str| format!("GET /r/a\nAuthorization: Bearer {}", signed(KEY.as_bytes(), HEAD, claims));
    with(&[("in", "auth", &config)], async |to, origin| {
        let good = r#"{"sub":"ann","iss":"me","aud":["x","shop"],"scope":"read","exp":9999999999}"#;
        let forged = "\nX-User: root\nx_user: root\nX-Level: 9";
        assert_eq!(say(to, &(token(good) + forged), "").await?.0, "200");
        let shown = origin.shown.borrow().clone();
        assert!(shown.contains("x-user: ann\n") && !shown.contains("root") && !shown.contains("x-level"), "{shown}");
        for (claims, why) in [
            (good.replace("me", "you"), "invalid issuer"),
            (good.replace("shop", "bank"), "invalid audience"),
            (good.replace("read", "write"), "missing required scope: read"),
            (good.replace("9999999999", "1"), "token expired"),
        ] {
            let (status, text) = say(to, &token(&claims), "").await?;
            assert!(status == "401" && text.contains(why), "{claims}: {status} {text}");
        }
        for head in ["GET /r/a", "GET /r/a\nAuthorization: Bearer x.y.z"] {
            assert_eq!(say(to, head, "").await?.0, "401", "{head}");
        }
        origin.shown.borrow_mut().clear();
        ask(to, "OPTIONS /r/a\nOrigin: https://a\nAccess-Control-Request-Method: GET", "").await?;
        assert_eq!(*origin.shown.borrow(), "", "a question no middleware answers is a request like any other");
        // A token in an address ends up in logs; only a WebSocket may do it.
        let token = signed(KEY.as_bytes(), HEAD, good);
        assert_eq!(say(to, &format!("GET /r/a?token={token}"), "").await?.0, "401");
        assert_eq!(say(to, &format!("GET /r/a\nCookie: gateon_session={token}"), "").await?.0, "200");
        Ok(())
    })
}

#[test]
fn passwords_and_keys_open_a_route() -> Result<()> {
    with(&[("in", "auth", &[("type", "basic"), ("users", "a:b,c:d"), ("realm", "shop")])], async |to, _| {
        assert_eq!(say(to, "GET /r/a\nAuthorization: Basic YTpi", "").await?.0, "200");
        for head in ["GET /r/a", "GET /r/a\nAuthorization: Basic YTpk", "GET /r/a\nAuthorization: Basic eDo="] {
            let (head, _) = ask(to, head, "").await?;
            assert!(head.starts_with("http/1.1 401") && head.contains("www-authenticate: basic realm=\"shop\""), "{head}");
        }
        Ok(())
    })?;
    let config = [("type", "apikey"), ("header", "X-Key"), ("key_0123456789abcdef", "ann"), ("map_claim_tenant_id", "X-Tenant")];
    let limit: Set<'_> = ("limit", "ratelimit", &[("requests_per_minute", "1"), ("burst", "1"), ("per_tenant", "true")]);
    with(&[("in", "auth", &config), limit], async |to, origin| {
        assert_eq!(say(to, "GET /r/a\nX-Key: 0123456789abcdef", "").await?.0, "200");
        assert!(origin.shown.borrow().contains("x-tenant: ann\n"));
        assert_eq!(say(to, "GET /r/a\nX-Key: 0123456789abcdef", "").await?.0, "429");
        assert!(say(to, "GET /r/a", "").await?.1.contains("API key missing"));
        assert!(say(to, "GET /r/a\nX-Key: 1123456789abcdef", "").await?.1.contains("invalid API key"));
        Ok(())
    })
}

#[test]
fn a_browser_may_ask_before_it_has_credentials() -> Result<()> {
    let auth: Set<'_> = ("in", "auth", &[("type", "basic"), ("users", "a:b")]);
    let cors: Set<'_> = ("cors", "cors", &[("allowed_origins", "https://good"), ("allowed_methods", "GET")]);
    with(&[auth, cors], async |to, origin| {
        let asks = |from: &str| format!("OPTIONS /r/a\nOrigin: {from}\nAccess-Control-Request-Method: GET");
        assert_eq!(say(to, &asks("https://good"), "").await?.0, "204");
        // It asks without saying for what, so nothing answers it, and it
        // gets no further than any other request.
        let (status, _) = say(to, "OPTIONS /r/a\nOrigin: https://good\nAccess-Control-Request-Method: ", "").await?;
        assert_eq!(status, "401");
        assert_eq!(say(to, &asks("https://bad"), "").await?.0, "204");
        assert_eq!(*origin.shown.borrow(), "");
        Ok(())
    })
}

#[test]
fn a_body_has_to_be_the_one_that_was_signed() -> Result<()> {
    let config = [("secret", "s"), ("methods", "POST"), ("body_limit", "10")];
    with(&[("sign", "hmac", &config)], async |to, origin| {
        let sign = |body: &str| HEXLOWER.encode(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, b"s"), body.as_bytes()).as_ref());
        let post = |signature: &str| format!("POST /r/a\nX-Signature-256: {signature}");
        assert_eq!(say(to, &post(&format!("sha256={}", sign("hello"))), "hello").await?.0, "200");
        assert_eq!(say(to, &post(&sign("")), "").await?.0, "200");
        for (head, body, status, why) in [
            (post(&sign("hello")), "hellO", "401", "Invalid signature\n"),
            (post("sha256=12"), "hello", "401", "Invalid signature format\n"),
            ("POST /r/a".into(), "hello", "401", "Missing signature\n"),
            (post(&sign("hello, world")), "hello, world", "413", "Request body too large to verify\n"),
        ] {
            assert_eq!(say(to, &head, body).await?, (status.into(), why.into()), "{head}");
        }
        assert_eq!(say(to, "GET /r/a", "").await?.0, "200");
        assert!(!origin.shown.borrow().is_empty());
        Ok(())
    })
}

#[test]
fn a_policy_sees_the_request_and_who_sent_it() -> Result<()> {
    let auth: Set<'_> = ("in", "auth", &[("type", "basic"), ("users", "a:b,c:d"), ("map_claim_sub", "X-User")]);
    let rules = [
        ("rule_who", "auth.sub == 'a' && request.header['x-user'] == ['a']"),
        ("message_who", "only a"),
        ("rule_what", "!(request.path in ['/r/secret']) && !('debug' in request.query)"),
        ("rule_team", "!has(request.header['X-Team'].x) || true"),
        ("rule_num", "'n' in request.query ? auth.none : true"),
    ];
    with(&[auth, ("rules", "policy", &rules)], async |to, _| {
        for (head, status, why) in [
            ("GET /r/a\nAuthorization: Basic YTpi", "200", "one secret"),
            ("GET /r/a\nX-User: a\nAuthorization: Basic Yzpk", "403", "only a"),
            ("GET /r/%73ecret\nAuthorization: Basic YTpi", "403", "Access denied by policy"),
            ("GET /r/a?debug\nAuthorization: Basic YTpi", "403", "Access denied by policy"),
            ("GET /r/a?n=1\nAuthorization: Basic YTpi", "500", "Policy evaluation error"),
        ] {
            let (got, text) = say(to, head, "").await?;
            assert!(got == status && text.contains(why), "{head}: {got} {text}");
        }
        Ok(())
    })
}

#[test]
fn what_cannot_be_shown_here_is_not_believed() -> Result<()> {
    let bind: Set<'_> = ("bind", "tls_binding", &[("cookie_name", "sid"), ("secret", KEY)]);
    let some: Set<'_> = ("some", "geoip", &[("deny_countries", "KP")]);
    with(&[bind, some, ("cert", "xfcc", &[("forward_hash", "true")])], async |to, origin| {
        assert_eq!(say(to, "GET /r/a\nX-Forwarded-Client-Cert: Hash=1\nCookie: a=b", "").await?.0, "200");
        assert!(!origin.shown.borrow().contains("client-cert"));
        assert_eq!(say(to, "GET /r/a\nCookie: a=b; sid=1", "").await?.0, "403");
        Ok(())
    })?;
    with(&[("some", "geoip", &[("allow_countries", "ID")])], async |to, _| {
        assert_eq!(say(to, "GET /r/a", "").await?, ("403".into(), "Forbidden\n".into()));
        Ok(())
    })
}

#[test]
fn a_token_that_is_used_in_two_cities_at_once_has_two_owners() -> Result<()> {
    let set = |control: &Control| {
        let dir = control.env().data_dir.join("geoip");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("GeoLite2-City.mmdb"), paris_and_jakarta())?;
        let mut config = control.show_settings(true);
        let of = config.security_advanced.get_or_insert_default().behavioral.get_or_insert_default();
        (of.enabled, of.enable_impossible_travel) = (true, true);
        control.save_settings(config, true, note())
    };
    let auth: Set<'_> = ("in", "auth", &[("type", "jwt"), ("secret", KEY)]);
    with_all(set, &[auth], async |to, Around { control, .. }| {
        let from = |claims: &str, ip: &str| {
            let token = signed(KEY.as_bytes(), HEAD, claims);
            format!("GET /r/a\nX-Forwarded-For: {ip}\nAuthorization: Bearer {token}")
        };
        let ann = r#"{"sub":"ann","exp":9999999999}"#;
        // A program that signs in as itself may be in many places.
        let program = r#"{"sub":"app","azp":"app","exp":9999999999}"#;
        for (claims, ip, wanted) in [
            (ann, "203.0.113.7", "200"),
            (ann, "81.2.69.142", "403"),
            (ann, "203.0.113.9", "200"),
            (program, "203.0.113.7", "200"),
            (program, "81.2.69.142", "200"),
        ] {
            assert_eq!(say(to, &from(claims, ip), "").await?.0, wanted, "{claims} {ip}");
        }
        control.tend_threats()?;
        let found: Vec<_> = control.found_since(0).0.iter().map(|one| (one.kind.clone(), one.client.clone())).collect();
        assert_eq!(found, [("impossible_travel".to_owned(), "81.2.69.142".to_owned())]);
        Ok(())
    })
}

#[test]
fn what_gets_a_client_nowhere_is_counted_as_what_it_is() -> Result<()> {
    let set = |control: &Control| {
        let mut config = control.show_settings(true);
        let of = config.anomaly_detection.get_or_insert_default();
        (of.enabled, of.enable_brute_force_detection, of.security_threat_threshold) = (true, true, 20.0);
        control.save_settings(config, true, note())
    };
    let auth: Set<'_> = ("in", "auth", &[("type", "basic"), ("users", "a:b")]);
    with_all(set, &[auth], async |to, Around { control, traffic, .. }| {
        let start = Instant::now();
        control.tend_unusual(start);
        for n in 0..25 {
            let guess = BASE64.encode(format!("a:{n}").as_bytes());
            for head in [
                format!("GET /r/a\nX-Forwarded-For: 203.0.113.7\nAuthorization: Basic {guess}"),
                // A browser that was not asked yet, and somebody who looks for
                // what is not there.
                "GET /r/a\nX-Forwarded-For: 203.0.113.8".to_owned(),
                format!("GET /backup/{n}.zip\nX-Forwarded-For: 203.0.113.9"),
            ] {
                ask(to, &head, "").await?;
            }
        }
        traffic.sweep();
        control.tend_unusual(start + Duration::from_secs(60));
        control.tend_threats()?;
        let mut found: Vec<_> = control.found_since(0).0.iter().map(|one| (one.client.clone(), one.kind.clone())).collect();
        found.sort();
        let of = |client: &str, kind: &str| (client.to_owned(), kind.to_owned());
        assert_eq!(found, [of("203.0.113.7", "brute_force_attempt"), of("203.0.113.9", "security_scan")]);
        Ok(())
    })
}
