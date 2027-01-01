// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Requests that have to show something before they get through.

use std::net::SocketAddr;

use aws_lc_rs::hmac;
use beerus::Result;
use data_encoding::HEXLOWER;

use super::tests::{Set, ask, with};
use crate::domain::jwt::tests::signed;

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
