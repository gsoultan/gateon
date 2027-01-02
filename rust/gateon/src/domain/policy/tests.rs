// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Every kind of middleware, as the dashboard and the conformance suite
//! write it, and what each refuses.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use beerus::Result;
use gateon_proto::v1::Middleware;

use super::access::Shows;
use super::message::{Change, Reroute as PathChange};
use super::{Host, Policy, Work};

const LONG: &str = "0123456789abcdef0123456789abcdef";

fn middleware(kind: &str, config: &[(&str, &str)]) -> Middleware {
    let config = config.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
    Middleware { id: "m".into(), r#type: kind.into(), config, ..Middleware::default() }
}

/// The settings of a firewall.
pub(crate) fn firewall(config: &[(&str, &str)]) -> Result<super::Firewall> {
    match read("waf", config)? {
        Work::Firewall(own) => Ok(*own),
        other => Err(crate::domain::fail::invalid(format!("{other:?}"))),
    }
}

fn read(kind: &str, config: &[(&str, &str)]) -> Result<Work> {
    Policy::read(&middleware(kind, config)).map(|policy| policy.work)
}

/// The setting a refusal names.
fn refusal(kind: &str, config: &[(&str, &str)]) -> String {
    let refused = Policy::read(&middleware(kind, config)).err().map(|e| e.message);
    refused.as_deref().and_then(|why| why.split_once(':')).map(|(name, _)| name.to_owned()).unwrap_or_default()
}

#[test]
fn what_the_conformance_suite_saves_is_read() {
    let samples: serde_json::Value =
        serde_json::from_str(include_str!("../../../../gateon-conformance/surface/middlewares.json")).unwrap_or_default();
    let samples: BTreeMap<String, serde_json::Value> = serde_json::from_value(samples).unwrap_or_default();
    assert!(samples.len() > 40);
    for (name, sample) in samples {
        let Some(kind) = sample.get("type").and_then(|t| t.as_str()) else { continue };
        let config: HashMap<String, String> =
            sample.get("config").cloned().and_then(|c| serde_json::from_value(c).ok()).unwrap_or_default();
        let config = config.into_iter().map(|(k, v)| (k, v.replace("{auth}", "4181").replace("{closed}", "4182"))).collect();
        let sample = Middleware { r#type: kind.into(), config, ..Middleware::default() };
        let read = Policy::read(&sample);
        assert_eq!(read.is_ok(), name != "refused", "{name}: {:?}", read.err().map(|e| e.message));
    }
}

#[test]
fn every_preset_can_be_saved() {
    let presets: serde_json::Value = serde_json::from_str(include_str!("../../transport/presets.json")).unwrap_or_default();
    let all: Vec<_> =
        presets.as_array().into_iter().flatten().filter_map(|p| p.get("middlewares")?.as_array()).flatten().collect();
    assert!(all.len() > 7);
    for one in all {
        let kind = one.get("type").and_then(|t| t.as_str()).unwrap_or_default();
        let config: BTreeMap<String, String> =
            one.get("config").cloned().and_then(|c| serde_json::from_value(c).ok()).unwrap_or_default();
        let pairs: Vec<(&str, &str)> = config.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert!(read(kind, &pairs).is_ok(), "{kind}: {}", refusal(kind, &pairs));
    }
}

#[test]
fn a_tarpit_is_refused_as_the_dashboard_refuses_it() {
    let shared = include_str!("../../../../../internal/middleware/security/testdata/tarpit_save.json");
    let shared: serde_json::Value = serde_json::from_str(shared).unwrap_or_default();
    let cases = shared.get("cases").and_then(|c| c.as_array()).cloned().unwrap_or_default();
    assert!(cases.len() > 10);
    for case in cases {
        let config: HashMap<String, String> =
            case.get("config").cloned().and_then(|c| serde_json::from_value(c).ok()).unwrap_or_default();
        let pairs: Vec<(&str, &str)> = config.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(Some(refusal("tarpit", &pairs).as_str()), case.get("refused").and_then(|r| r.as_str()), "{case}");
    }
}

/// A kind, its settings, and the one that will not do.
type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str);

fn all_refused(cases: &[Case<'_>]) {
    for (kind, config, setting) in cases {
        assert_eq!(refusal(kind, config), *setting, "{kind} {config:?}");
    }
}

#[test]
fn limits_that_would_not_limit_are_refused() {
    all_refused(&[
        ("ratelimit", &[("requests_per_minute", "many")], "requests_per_minute"),
        ("ratelimit", &[("requests_per_minute", "0")], "requests_per_minute"),
        ("ratelimit", &[("per_ip", "false")], "per_ip"),
        ("ratelimit", &[("burst", "-1")], "burst"),
        ("ratelimit", &[("strategy", "user")], "strategy"),
        ("ratelimit", &[("request_per_minute", "5")], "request_per_minute"),
        ("ratelimit", &[("storage", "disk")], "storage"),
        ("inflightreq", &[], "amount"),
        ("inflightreq", &[("amount", "5"), ("per_ip", "yes")], "per_ip"),
        ("buffering", &[("max_request_body_bytes", "0")], "max_request_body_bytes"),
        ("circuit_breaker", &[("error_threshold", "0")], "error_threshold"),
        ("circuit_breaker", &[("error_threshold", "1.5")], "error_threshold"),
        ("circuit_breaker", &[("error_threshold", "NaN")], "error_threshold"),
        ("circuit_breaker", &[("window_size", "10")], "window_size"),
        ("compress", &[("algorithm", "zip")], "algorithm"),
        ("retry", &[("attempts", "1")], "attempts"),
        ("graphql_firewall", &[("max_depth", "ten")], "max_depth"),
        ("graphql_firewall", &[("field_costs", r#"{"a": "x"}"#)], "field_costs"),
        ("graphql_firewall", &[("field_costs", r#"{"a": 1"#)], "field_costs"),
    ]);
}

#[test]
fn a_way_in_that_is_open_to_anybody_is_refused() {
    let provider = ("issuer", "https://id.example");
    all_refused(&[
        ("auth", &[], "type"),
        ("auth", &[("type", "jwt"), ("secret", "short")], "secret"),
        ("auth", &[("type", "jwt"), ("jwks_url", "https://id.example/keys")], "audience"),
        ("auth", &[("type", "oidc"), provider], "audience"),
        ("auth", &[("type", "oidc"), ("audience", "a"), ("issuer", "id.example")], "issuer"),
        ("auth", &[("type", "basic"), ("users", "ann:")], "users"),
        ("auth", &[("type", "basic"), ("users", "ann:a,ann:b")], "users"),
        ("auth", &[("type", "basic"), ("username", "ann")], "users"),
        ("auth", &[("type", "apikey"), ("key_", "ann")], ""),
        ("auth", &[("type", "basic"), ("users", "a:b"), ("relm", "x")], "relm"),
        ("auth", &[("type", "jwt"), ("secret", LONG), ("dry_run", "yes")], "dry_run"),
        ("tls_binding", &[("secret", "short")], "secret"),
        ("forwardauth", &[("address", "auth.example/verify")], "address"),
        ("forwardauth", &[("address", "file:///etc/passwd")], "address"),
        ("oidc", &[provider, ("client_id", "a"), ("redirect_url", "/back")], "redirect_url"),
        ("ipfilter", &[("deny_list", "10.0.0.0/33")], "deny_list"),
        ("geoip", &[("deny_countries", "USA")], "deny_countries"),
        ("policy", &[("message_a", "no")], "message_a"),
        ("xfcc", &[("forward_by", "true")], "by"),
        ("xfcc", &[("forward_by", "true"), ("by", "spiffe://a;Hash=1")], "by"),
    ]);
}

#[test]
fn what_would_break_or_forge_a_message_is_refused() {
    all_refused(&[
        ("headers", &[("set_request_Content-Length", "5")], "set_request_Content-Length"),
        ("headers", &[("del_response_transfer-encoding", "")], "del_response_transfer-encoding"),
        ("headers", &[("set_request_Host", "a")], "set_request_Host"),
        ("headers", &[("set_response_X-A", "a\r\nSet-Cookie: b=c")], "set_response_X-A"),
        ("headers", &[("set_response_X A", "a")], "set_response_X A"),
        ("headers", &[("sts_seconds", "a year")], "sts_seconds"),
        ("rewrite", &[("pattern", "(")], "pattern"),
        ("stripprefixregex", &[], "regex"),
        ("replacepath", &[("path", "/a?b")], "path"),
        ("cors", &[("allowed_origins", "*"), ("allow_credentials", "true")], "allow_credentials"),
        ("cors", &[("preset", "standard"), ("allow_credentials", "true")], "allow_credentials"),
        ("cors", &[("preset", "restriced")], "preset"),
        ("cors", &[("allowed_origins", "app.example.com")], "allowed_origins"),
        ("grpcweb", &[("preset", "backend")], "preset"),
        ("errors", &[("status_codes", "200")], "status_codes"),
        ("errors", &[("status_codes", "500"), ("page_404", "x")], "page_404"),
        ("security_headers", &[("preset", "strictest")], "preset"),
        ("schema_validation", &[("schema", "{")], "schema"),
        ("waf", &[("sqli", "off")], "sqli"),
        ("waf", &[("openapi_mode", "enforced")], "openapi_mode"),
        ("waf", &[("app_profiles", "joomla")], "app_profiles"),
        ("waf", &[("paranoia_level", "5")], "paranoia_level"),
        ("honeypot", &[("paths", "/")], "paths"),
        ("file_security", &[("clamav_addr", "tcp://scanner.example:3310")], "clamav_addr"),
        ("file_security", &[("blocked_mime_types", "exe")], "blocked_mime_types"),
        ("entropy", &[("threshold", "0")], "threshold"),
        ("pow", &[("difficulty", "64")], "difficulty"),
    ]);
}

#[test]
fn what_is_read_is_what_was_written() -> Result<()> {
    let Work::Headers(headers) = read(
        "headers",
        &[("set_request_X-Env", " prod "), ("del_response_Server", ""), ("sts_seconds", "60"), ("sts_preload", "TRUE")],
    )?
    else {
        return Err(super::invalid("headers"));
    };
    assert_eq!(headers.request, [("X-Env".to_owned(), Change::Set("prod".into()))]);
    assert_eq!(headers.response, [("Server".to_owned(), Change::Remove)]);
    assert_eq!(headers.transport_security.as_deref(), Some("max-age=60; preload"));
    assert!(matches!(read("stripprefix", &[("prefixes", "/a, b/")])?, Work::Path(PathChange::Strip(p)) if p == ["/a", "/b"]));
    // Left blank next to a preset, a list is the preset's.
    let Work::Cors(Some(cors)) = read("cors", &[("preset", "standard"), ("allowed_origins", ""), ("allowed_methods", "")])?
    else {
        return Err(super::invalid("cors"));
    };
    assert_eq!((cors.origins.len(), cors.methods.len(), cors.age), (1, 3, 3600));
    assert!(matches!(read("cors", &[])?, Work::Cors(Some(cors)) if cors.origins.is_empty()));
    assert!(matches!(read("cors", &[("preset", "backend")])?, Work::Cors(None)));
    // The dashboard keeps the settings of another kind of sign-in.
    let kept = read("auth", &[("type", "basic"), ("username", "ann"), ("password", "p"), ("jwks_url", "x"), ("key_a", "b")])?;
    assert!(matches!(kept, Work::Auth(auth) if matches!(auth.shows, Shows::Basic { .. })));
    assert!(!format!("{:?}", read("hmac", &[("secret", "sign-me")])?).contains("sign-me"));
    Ok(())
}

#[test]
fn a_middleware_gets_only_what_the_gateway_has() {
    let bare = Host {
        has_redis: false,
        trusts_cloudflare: false,
        has_scanner: false,
        has_variable: &|_| false,
        references: &["$env:LISTED".to_owned()],
        audit: Path::new("/var/lib/gateon/audit/waf"),
    };
    let whole = Host { has_redis: true, has_scanner: true, trusts_cloudflare: true, has_variable: &|_| true, ..bare };
    let holds = |host: &Host<'_>, kind: &str, config: &[(&str, &str)]| {
        let middleware = middleware(kind, config);
        Policy::read(&middleware).and_then(|policy| policy.check(&middleware, host)).is_ok()
    };
    let cases: [Case<'_>; 7] = [
        ("ratelimit", &[("storage", "redis")], ""),
        ("auth", &[("type", "jwt"), ("secret", LONG), ("enable_revocation", "true")], ""),
        ("auth", &[("type", "apikey"), ("use_redis", "true")], ""),
        ("ipfilter", &[("trust_cloudflare_headers", "true")], ""),
        ("auth", &[("type", "jwt")], ""),
        ("hmac", &[], ""),
        ("file_security", &[("enable_clamav", "true")], ""),
    ];
    for (kind, config, _) in cases {
        assert!(!holds(&bare, kind, config) && holds(&whole, kind, config), "{kind} {config:?}");
    }
    assert!(holds(&bare, "file_security", &[("enable_clamav", "true"), ("clamav_addr", "tcp://127.0.0.1:3310")]));
    assert!(holds(&bare, "hmac", &[("secret", "$env:LISTED")]));
    assert!(!holds(&whole, "hmac", &[("secret", "$env:PATH")]));
    assert_eq!(refusal("headers", &[("set_response_X-A", "$env:LISTED")]), "set_response_X-A");
    for (log, is_kept) in [
        ("shop.log", true),
        ("team/shop.log", true),
        ("/var/lib/gateon/audit/waf/shop.log", true),
        ("../shop.log", false),
        ("/etc/cron.d/x", false),
        ("/var/lib/gateon/audit/waf/../x", false),
        ("/var/lib/gateon/audit/waf", false),
    ] {
        assert_eq!(holds(&bare, "waf", &[("audit_log_path", log)]), is_kept, "{log}");
    }
}
