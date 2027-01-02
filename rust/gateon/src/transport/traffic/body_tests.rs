// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Queries and JSON on their way to a backend.

use std::net::SocketAddr;

use beerus::Result;

use super::tests::{ask, with};

async fn say(to: SocketAddr, head: &str, body: &str) -> Result<(String, String)> {
    let (head, text) = ask(to, head, body).await?;
    Ok((head.get(9..12).unwrap_or_default().to_owned(), String::from_utf8_lossy(&text).trim_end().to_owned()))
}

#[test]
fn a_query_is_judged_wherever_it_is() -> Result<()> {
    let key = ("in", "auth", &[("type", "apikey"), ("header", "X-Key"), ("key_0123456789abcdef", "ann")][..]);
    let how = [("max_depth", "3"), ("max_complexity", "10"), ("field_claims", r#"{"salary":"hr","mail":"tenant_id"}"#)];
    with(&[key, ("g", "graphql_firewall", &how)], async |to, origin| {
        let post = "POST /r/a\nX-Key: 0123456789abcdef\nContent-Type: application/json";
        let good = r#"{"query":"{a{b{__typename}}}","variables":{"x":[1]}}"#;
        assert_eq!(say(to, post, good).await?.0, "200");
        assert!(origin.asked.borrow().last().is_some_and(|asked| asked.ends_with(good)), "it is passed on as it came");
        for (head, body, status, why) in [
            (post, r#"{"query":"{a{b{c{d}}}}"}"#, "403", "GraphQL query depth 4 exceeds limit 3"),
            (
                post,
                r#"[{"query":"{a b c d e f}"},{"query":"{a b c d e f}"}]"#,
                "403",
                "GraphQL query complexity 12 exceeds limit 10",
            ),
            (post, r#"{"query":"{salary}"}"#, "403", "access denied for field: salary (requires claim: hr)"),
            (post, r#"{"query":"{a"}"#, "400", "GraphQL parse error"),
            (post, r#"{"query":"{a}","query":"{b}"}"#, "400", "ambiguous duplicate keys"),
            ("GET /r/a?query=%7B__schema%7Ba%7D%7D\nX-Key: 0123456789abcdef", "", "403", "GraphQL introspection is disabled"),
            ("GET /r/a?query=%7Ba%7D&query=%7Bb%7D\nX-Key: 0123456789abcdef", "", "400", "ambiguous query parameters"),
            ("PUT /r/a\nX-Key: 0123456789abcdef", r#"{"query":"{__schema{a}}"}"#, "403", "introspection"),
        ] {
            let (is, text) = say(to, head, body).await?;
            assert!(is == status && text.contains(why), "{head} {body}: {is} {text}");
        }
        assert_eq!(say(to, post, r#"{"query":"{mail}"}"#).await?.0, "200");
        assert_eq!(say(to, "GET /r/a?id=1\nX-Key: 0123456789abcdef", "").await?.0, "200");
        Ok(())
    })
}

#[test]
fn a_body_is_as_the_schema_says_or_goes_nowhere() -> Result<()> {
    let schema = r#"{"type":"object","properties":{"id":{"type":"integer"},"text":{}},"required":["id"]}"#;
    with(&[("s", "schema_validation", &[("schema", schema), ("max_body_bytes", "200000")])], async |to, origin| {
        let post = "POST /r/a\nContent-Type: Application/JSON ; charset=utf-8";
        let large = format!(r#"{{"id":1,"text":"{}"}}"#, "a".repeat(150_000));
        for good in [r#"{"id": 1.0}"#, &large] {
            assert_eq!(say(to, post, good).await?.0, "200");
            assert!(origin.asked.borrow().last().is_some_and(|asked| asked.ends_with(good)));
        }
        for (head, body, why) in [
            (
                post,
                r#"{"id":"1"}"#,
                r#"{"details":{"type":{"keyword":"type","path":"/id","message":"is not of the type integer"}},"error":"Schema validation failed"}"#,
            ),
            (post, "{}", r#"lacks \"id\""#),
            (post, "{", "Invalid JSON"),
            (post, "", "Invalid JSON"),
            (post, r#"{"id":1,"ID":"x"}"#, "ambiguous duplicate keys"),
            ("PATCH /r/a", "[]", "is not of the type object"),
        ] {
            let (is, text) = say(to, head, body).await?;
            assert!(is == "400" && text.contains(why), "{body}: {is} {text}");
        }
        let (status, _) = say(to, post, &format!(r#"{{"id":1,"text":"{}"}}"#, "a".repeat(200_000))).await?;
        assert_eq!(status, "413");
        assert_eq!(say(to, "POST /r/a\nContent-Type: text/csv", "a,b").await?.0, "200");
        assert_eq!(say(to, "GET /r/a", "").await?.0, "200");
        Ok(())
    })
}
