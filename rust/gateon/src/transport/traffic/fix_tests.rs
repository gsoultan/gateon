// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What an operator makes of what was found: an exception of the firewall,
//! and a site whose pages may ask.

use std::net::SocketAddr;
use std::time::Duration;

use beerus::Result;
use gateon_proto::v1;

use super::tests::{Around, Set, ask, with_all};
use crate::usecase::{Control, Fixer, Note};

const INJECTION: &str = "1%27%20UNION%20SELECT%20password%20FROM%20users--";
const FORM: &str = "Content-Type: application/x-www-form-urlencoded";

/// The status of an answer to somebody new: who attacks is known, and would
/// be refused for that alone.
async fn status(to: SocketAddr, n: u8, head: &str, body: &str) -> Result<String> {
    let (head, _) = ask(to, &format!("{head}\nX-Forwarded-For: 11.0.0.{n}"), body).await?;
    Ok(head.chars().skip(9).take(3).collect())
}

fn by(role: &str) -> Fixer {
    let ip = std::net::Ipv4Addr::LOCALHOST.into();
    let note = Note { who: "ann".into(), ip, action: "update", resource: "waf", details: String::new() };
    Fixer { role: role.into(), is_admin: role == "admin", note }
}

/// Has the newest finding fixed, by somebody of this role.
async fn fix(control: &Control, role: &str) -> Result<v1::ApplyRecommendationResponse> {
    for _ in 0..200 {
        control.tend_threats()?;
        let all = control.findings(&v1::ListSecurityThreatsRequest::default())?.threats;
        if let Some(newest) = all.first() {
            let (anomaly_type, source) = (newest.r#type.clone(), newest.source.clone());
            return control.fix(
                &v1::ApplyRecommendationRequest { anomaly_type, source, threat_id: newest.id.clone(), ..<_>::default() },
                &by(role),
            );
        }
        kinetio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(<_>::default())
}

#[test]
fn an_exception_is_for_one_field_of_one_path() -> Result<()> {
    let wall: Set<'_> = ("wall", "waf", &[("origins", "a.example")]);
    let attack = |path: &str, field: &str| format!("GET {path}?page=2&{field}={INJECTION}");
    with_all(
        |_| Ok(()),
        &[wall],
        async |to, Around { control, .. }| {
            assert_eq!(status(to, 1, &attack("/r/a", "note"), "").await?, "403");
            let refused = fix(&control, "viewer").await?;
            assert!(!refused.success && refused.message.contains("your role"), "{refused:?}");
            assert_eq!(status(to, 2, &attack("/r/a", "note"), "").await?, "403");
            // The newest finding is about the second client.
            let who = [11, 0, 0, 2].into();
            assert!(control.threat(who) > 0.0);
            let done = fix(&control, "admin").await?;
            assert!(done.success && done.message.contains("For /r/a ") && done.message.contains("2010"), "{done:?}");
            assert!(done.message.contains("the field \"note\"") && !done.message.contains("page"), "{done:?}");
            assert!(control.threat(who) <= 0.0);
            // At once, for everybody, and for who sent it before.
            assert_eq!(status(to, 1, &attack("/r/a", "note"), "").await?, "200");
            for (n, head, body) in [
                (4, attack("/r/a", "page"), ""),
                (5, attack("/r/b", "note"), ""),
                (6, attack("/r/a/b", "note"), ""),
                (7, format!("POST /r/a\n{FORM}"), "other=1' UNION SELECT password FROM users--"),
                (8, "GET /r/a?note=%3Cscript%3Ealert(1)%3C/script%3E".to_owned(), ""),
            ] {
                assert_eq!(status(to, n, &head, body).await?, "403", "{head}");
            }
            // The same field is the same field where a form has it.
            assert_eq!(status(to, 9, &format!("POST /r/a\n{FORM}"), "note=1' UNION SELECT password FROM users--").await?, "200");
            Ok(())
        },
    )
}

#[test]
fn a_fix_is_no_way_around_what_a_role_may() -> Result<()> {
    let set = |control: &Control| {
        let permissions = vec![v1::Permission { resource: "diagnostics".into(), action: "*".into() }];
        let roles = vec![v1::RolePolicy { role: "watch".into(), permissions }];
        let rbac = Some(v1::RBACConfig { enabled: true, roles });
        control.save_settings(v1::GlobalConfig { rbac, ..v1::GlobalConfig::default() }, true, by("admin").note)
    };
    let cors: Set<'_> = ("cors", "cors", &[("allowed_origins", "https://good"), ("allowed_methods", "GET")]);
    for (middleware, head) in [
        (("wall", "waf", &[("origins", "a.example")][..]), format!("GET /r/a?id={INJECTION}")),
        (cors, "GET /r/a\nOrigin: https://app.example".to_owned()),
    ] {
        with_all(set, &[middleware], async |to, Around { control, .. }| {
            status(to, 1, &head, "").await?;
            let done = fix(&control, "watch").await?;
            assert!(!done.success && done.message.contains("your role"), "{done:?}");
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn nobody_gets_an_exception_for_more_than_they_sent() -> Result<()> {
    let wall: Set<'_> = ("wall", "waf", &[("origins", "a.example")]);
    for path in ["/r/*", "/r/gateon_tok_abcdefgh"] {
        with_all(
            |_| Ok(()),
            &[wall],
            async |to, Around { control, .. }| {
                let head = format!("GET {path}?id={INJECTION}");
                assert_eq!(status(to, 1, &head, "").await?, "403");
                let done = fix(&control, "admin").await?;
                assert!(!done.success && done.message.contains("nothing was changed"), "{done:?}");
                assert_eq!(status(to, 2, &format!("GET /r/a?id={INJECTION}"), "").await?, "403");
                Ok(())
            },
        )?;
    }
    Ok(())
}

#[test]
fn a_site_is_let_in_by_its_name_and_not_by_a_list() -> Result<()> {
    let cors: Set<'_> = ("cors", "cors", &[("allowed_origins", "https://good"), ("allowed_methods", "GET")]);
    for (origin, role, is_done) in [
        ("https://app.example", "admin", true),
        ("https://app.example", "viewer", false),
        ("https://a.example,https://evil.example", "admin", false),
        ("*", "admin", false),
        ("null", "admin", false),
    ] {
        with_all(
            |_| Ok(()),
            &[cors],
            async |to, Around { control, .. }| {
                let head = format!("GET /r/a\nOrigin: {origin}");
                assert!(!ask(to, &head, "").await?.0.contains("access-control-allow-origin"));
                let done = fix(&control, role).await?;
                assert_eq!(done.success, is_done, "{origin} {role}: {done:?}");
                let is_in = ask(to, &head, "").await?.0.contains(&format!("access-control-allow-origin: {origin}\r\n"));
                assert_eq!(is_in, is_done, "{origin} {role}");
                assert!(ask(to, "GET /r/a\nOrigin: https://good", "").await?.0.contains("allow-origin: https://good"));
                Ok(())
            },
        )?;
    }
    Ok(())
}

#[test]
fn a_method_a_site_may_not_use_is_no_site_to_let_in() -> Result<()> {
    let cors: Set<'_> = ("cors", "cors", &[("allowed_origins", "https://good"), ("allowed_methods", "GET")]);
    with_all(
        |_| Ok(()),
        &[cors],
        async |to, Around { control, .. }| {
            ask(to, "DELETE /r/a\nOrigin: https://good", "").await?;
            let done = fix(&control, "admin").await?;
            assert!(done.success && done.message.contains("allowed already"), "{done:?}");
            Ok(())
        },
    )
}
