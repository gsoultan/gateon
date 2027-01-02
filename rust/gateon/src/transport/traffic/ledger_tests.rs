// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the files of the firewalls have of the requests.

use std::path::Path;

use beerus::Result;
use gateon_proto::v1;
use kinetio_http::json::{Value, from_slice};

use super::tests::{Around, Set, ask, with_all};
use crate::usecase::{Control, Note};

const ATTACK: &str = "GET /r/a?id=1%27%20UNION%20SELECT%20password%20FROM%20users--";

/// The lines of a file below the directory of these files.
pub(super) fn lines(control: &Control, name: &str) -> Result<Vec<Value>> {
    let path = control.env().data_dir.join("audit/waf").join(name);
    let text = if Path::new(&path).exists() { std::fs::read_to_string(path)? } else { String::new() };
    text.lines().map(|line| from_slice(line.as_bytes()).map_err(|e| crate::domain::fail::invalid(e.to_string()))).collect()
}

/// Sends these through a gateway that has such middlewares and settings;
/// gives the lines of `file`.
fn written(waf: Option<v1::WafConfig>, middlewares: &[Set<'_>], file: &str, asks: &[&str]) -> Result<Vec<Value>> {
    let mut all = Vec::new();
    let set = |control: &Control| {
        let Some(waf) = waf else { return Ok(()) };
        let ip = std::net::Ipv4Addr::LOCALHOST.into();
        let note = Note { who: "a".into(), ip, action: "update", resource: "settings", details: String::new() };
        let config = v1::GlobalConfig { waf: Some(v1::WafConfig { enabled: true, ..waf }), ..v1::GlobalConfig::default() };
        control.save_settings(config, true, note)
    };
    with_all(set, middlewares, async |to, Around { control, origin, .. }| {
        let answer = b"card 4111 1111 1111 1111".to_vec();
        *origin.given.borrow_mut() = Some((vec![("content-type", "text/plain")], vec![answer]));
        for (n, head) in asks.iter().enumerate() {
            let _ = ask(to, &format!("{head}\nX-Forwarded-For: 11.0.0.{n}"), "").await?;
        }
        // A request is written down once its answer has left.
        for _ in 0..50 {
            control.tend_ledgers();
            all = lines(&control, file)?;
            if !all.is_empty() {
                break;
            }
            kinetio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        Ok(())
    })?;
    Ok(all)
}

/// What is under `path` in it, whose names are parted by dots.
pub(super) fn at<'a>(of: &'a Value, path: &str) -> &'a Value {
    path.split('.').try_fold(of, |of, name| of.get(name)).unwrap_or(&Value::Null)
}

fn text<'a>(of: &'a Value, path: &str) -> &'a str {
    at(of, path).as_str().unwrap_or_default()
}

fn number(of: &Value, path: &str) -> Option<i64> {
    if let Value::Number(number) = at(of, path) { number.as_i64() } else { None }
}

#[test]
fn a_line_says_why_and_what_would_let_just_that_through() -> Result<()> {
    let wall: Set<'_> = ("wall", "waf", &[("origins", "a.example")]);
    let all = written(None, &[wall], "r_audit.log", &[ATTACK, "GET /r/a?q=fine"])?;
    let [one] = &all[..] else { return Err(crate::domain::fail::invalid(format!("{all:?}"))) };
    assert_eq!((at(one, "blocked"), text(one, "route"), text(one, "method")), (&Value::Bool(true), "r", "GET"));
    assert_eq!((text(one, "client_ip"), text(one, "uri")), ("11.0.0.0", ATTACK.trim_start_matches("GET ")));
    assert_eq!((text(one, "rule_id"), text(one, "severity"), text(one, "reason")), ("2010", "critical", "rule"));
    assert_eq!(number(one, "status"), Some(403));
    assert!(text(one, "matched_bytes").to_ascii_uppercase().contains("UNION"), "{one:?}");
    assert!(number(one, "matched_at.length") > Some(5) && !text(one, "confidence").is_empty(), "{one:?}");
    assert_eq!(number(one, "suggested_exception.rule_id"), Some(2010));
    assert_eq!((text(one, "suggested_exception.path"), text(one, "suggested_exception.target")), ("/r/a", text(one, "target")));
    assert!(matches!(at(one, "matched_rules"), Value::Array(rules) if rules.contains(&Value::String("2010".into()))), "{one:?}");
    assert!(text(one, "time").starts_with("20") && text(one, "time").ends_with('Z'), "{one:?}");
    Ok(())
}

#[test]
fn no_credential_gets_into_a_line() -> Result<()> {
    let wall: Set<'_> = ("wall", "waf", &[("origins", "a.example"), ("dlp", "true"), ("disable_entropy", "true")]);
    let union = "1%27%20UNION%20SELECT%20password%20FROM%20users--";
    let bare = "1' UNION SELECT password FROM users--";
    for head in [
        format!("GET /r/a?token={union}"),
        format!("GET /r/a\nCookie: a={bare}"),
        format!("GET /r/a\nX-Api-Key: {bare}"),
        format!("GET /r/a?id={union}%20gateon_tok_abcdefgh"),
        // It is not in what matched, but in the same value.
        format!("GET /r/a?q=%3Cscript%3Ealert(1)%3C/script%3E&pad={}&token=s3cr3tvalue", "a%20".repeat(600)),
        // What a backend leaks is a credential too.
        "GET /r/a".to_owned(),
    ] {
        let all = written(None, &[wall], "r_audit.log", &[&head])?;
        let [one] = &all[..] else { return Err(crate::domain::fail::invalid(format!("{head}: {all:?}"))) };
        assert_eq!((at(one, "matched_bytes_withheld"), at(one, "matched_bytes")), (&Value::Bool(true), &Value::Null), "{head}");
        let told = format!("{one:?}");
        assert!(
            (head.contains("?id=") || !told.contains("UNION")) && !told.contains("4111") && !told.contains("gateon_tok"),
            "{head}: {told}"
        );
    }
    Ok(())
}

#[test]
fn a_rule_of_the_operator_shows_no_credential_either() -> Result<()> {
    let set = |control: &Control| {
        let definition = r#"{"targets":["cookies","args"],"operator":{"kind":"contains","pattern":"evil"},"severity":"critical","confidence":"high","msg":"m"}"#;
        let rule = v1::WafRule { name: "a".into(), directive: definition.into(), enabled: true, ..v1::WafRule::default() };
        control.add_waf_rule(Some(&rule)).map(drop)
    };
    with_all(set, &[("wall", "waf", &[("origins", "a.example")])], async |to, Around { control, .. }| {
        let (head, _) = ask(to, "GET /r/a\nCookie: theme=evil", "").await?;
        assert!(head.starts_with("http/1.1 403"), "{head}");
        kinetio::time::sleep(std::time::Duration::from_millis(5)).await;
        control.tend_ledgers();
        let all = lines(&control, "r_audit.log")?;
        let told: Vec<_> = all.iter().map(|one| (text(one, "key"), at(one, "matched_bytes_withheld"))).collect();
        assert_eq!(told, [("theme", &Value::Bool(true))]);
        // Of a value that has a credential in it, not even the rest is shown.
        for (query, is_withheld) in [("note=evil%20gateon_tok_abcdefgh", true), ("note=evil%20word", false)] {
            ask(to, &format!("GET /r/a?{query}"), "").await?;
            kinetio::time::sleep(std::time::Duration::from_millis(5)).await;
            control.tend_ledgers();
            let all = lines(&control, "r_audit.log")?;
            let shown = all.last().map(|one| at(one, "matched_bytes").as_str().is_none());
            assert_eq!(shown, Some(is_withheld), "{query}");
        }
        Ok(())
    })
}

#[test]
fn a_request_is_one_line_in_a_file_that_is_named_or_usual() -> Result<()> {
    let waf = || Some(v1::WafConfig { paranoia_level: 1, ..v1::WafConfig::default() });
    let first = "gateon-global-waf_audit.log";
    // The gateway's own, which a route's that is set up alike does not repeat.
    assert_eq!(written(waf(), &[("wall", "waf", &[])], first, &[ATTACK])?.len(), 1);
    // Both write into one that the gateway names.
    let named = Some(v1::WafConfig { audit_log_path: "audit/waf/all.log".into(), audit_only: true, ..v1::WafConfig::default() });
    let all = written(named, &[("sql", "sqli_recognition", &[])], "all.log", &[ATTACK])?;
    assert_eq!(all.iter().map(|one| at(one, "blocked")).collect::<Vec<_>>(), [&Value::Bool(false)]);
    // A route that names one has it, of what the gateway's lets through.
    let own: Set<'_> = ("wall", "waf", &[("audit_log_path", "team/a.log")]);
    assert_eq!(written(waf(), &[own], "team/a.log", &["GET /r/a", ATTACK])?.len(), 0);
    let watching = Some(v1::WafConfig { audit_only: true, ..v1::WafConfig::default() });
    assert_eq!(written(watching, &[own], "team/a.log", &["GET /r/a", ATTACK])?.len(), 1);
    Ok(())
}

#[test]
fn requests_nothing_was_found_in_are_lines_only_where_that_is_asked_for() -> Result<()> {
    let first = "gateon-global-waf_audit.log";
    let waf = |all, brief| {
        let waf = v1::WafConfig { audit_log_all_requests: all, audit_log_relevant_only: brief, ..v1::WafConfig::default() };
        Some(v1::WafConfig { paranoia_level: 1, ..waf })
    };
    for (all, brief, count) in [(false, false, 0), (true, false, 1), (true, true, 0)] {
        assert_eq!(written(waf(all, brief), &[], first, &["GET /r/a?q=fine"])?.len(), count, "{all} {brief}");
    }
    let own: Set<'_> = ("wall", "waf", &[("audit_log_relevant_only", "false")]);
    let all = written(waf(false, false), &[own], "r_audit.log", &["GET /r/a?q=fine"])?;
    let told = all.iter().map(|one| (text(one, "reason"), at(one, "rule_id"))).collect::<Vec<_>>();
    assert_eq!(told, [("no_match", &Value::Null)]);
    // What is refused for its form is no match of a rule, and is told.
    let all = written(None, &[("wall", "waf", &[])], "r_audit.log", &["TRACE /r/a"])?;
    assert_eq!(all.iter().map(|one| text(one, "reason")).collect::<Vec<_>>(), ["protocol_violation"]);
    Ok(())
}
