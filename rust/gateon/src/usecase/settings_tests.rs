// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who may change which settings, and what a file of objects does.

use beerus::{Code, Result};
use gateon_proto::v1;

use super::first_run_tests::signed_in;
use super::object_tests::{entrypoint, furnished, middleware, route, service, started};
use super::{Bundle, Imported, Note};
use crate::domain::withheld::PLACEHOLDER;
use crate::scratch;

/// Somebody's change, for the audit trail.
pub(crate) fn note() -> Note {
    Note { who: "ann".into(), ip: [192, 0, 2, 1].into(), action: "update", resource: "global_config", details: String::new() }
}

fn refused(saved: Result<()>, code: Code) -> bool {
    saved.is_err_and(|e| e.code == code)
}

#[test]
fn an_operator_changes_no_setting_that_is_an_administrators() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let stored = control.show_settings(true);
    let management = v1::ManagementConfig { bind: "127.0.0.1".into(), ..stored.management.clone().unwrap_or_default() };
    let update = v1::GlobalConfig { management: Some(management), ..v1::GlobalConfig::default() };
    assert!(refused(control.save_settings(update.clone(), false, note()), Code::FORBIDDEN));
    assert_eq!(control.show_settings(true), stored);
    control.save_settings(update, true, note())?;
    assert_ne!(control.show_settings(true), stored);

    // What is shown can be sent back as it is.
    let shown = control.show_settings(true);
    control.save_settings(shown.clone(), false, note())?;
    assert_eq!(control.show_settings(true), shown);
    Ok(())
}

#[test]
fn settings_the_next_start_would_fail_over_are_refused() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let management = v1::ManagementConfig { bind: "nowhere at all".into(), ..v1::ManagementConfig::default() };
    let update = v1::GlobalConfig { management: Some(management), ..v1::GlobalConfig::default() };
    assert!(refused(control.save_settings(update, true, note()), Code::INVALID));
    Ok(())
}

#[test]
fn a_new_session_key_ends_every_session() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let accounts = control.accounts()?;
    let session = signed_in(&control, "ann", "viewer")?;
    assert!(accounts.peek(&session).is_ok());
    let with_key = |key: &str| {
        let auth = v1::AuthConfig { paseto_secret: key.into(), ..control.config().auth.clone().unwrap_or_default() };
        v1::GlobalConfig { auth: Some(auth), ..v1::GlobalConfig::default() }
    };
    assert!(refused(control.save_settings(with_key("short"), true, note()), Code::INVALID));
    assert!(accounts.peek(&session).is_ok());
    control.save_settings(with_key("fedcba9876543210fedcba9876543210"), true, note())?;
    assert!(accounts.peek(&session).is_err());
    Ok(())
}

#[test]
fn a_signed_audit_trail_has_a_key_that_nobody_is_shown() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let audit = v1::AuditConfig { sign_entries: true, ..v1::AuditConfig::default() };
    control.save_settings(v1::GlobalConfig { audit: Some(audit), ..v1::GlobalConfig::default() }, true, note())?;
    let key = control.config().audit.clone().unwrap_or_default().signature_key;
    assert_eq!(key.len(), 64);
    let shown = control.show_settings(true);
    assert_eq!(shown.audit.clone().unwrap_or_default().signature_key, PLACEHOLDER);
    control.save_settings(shown, true, note())?;
    assert_eq!(control.config().audit.clone().unwrap_or_default().signature_key, key);
    Ok(())
}

#[test]
fn an_export_is_the_gateway_again_without_its_secrets() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    let file = control.export(true);
    let text = format!("{file:?}");
    assert!(text.contains(PLACEHOLDER) && !text.contains("s3cret"));
    let whole = Imported { services: 2, entry_points: 0, middlewares: 3, routes: 2, refused: Vec::new() };
    assert_eq!(control.rehearse(file.clone(), false), whole);
    assert_eq!(control.import(file.clone(), false), whole);
    assert_eq!(control.export(true), file);
    let key = control.objects(0, 0, "", |m: &v1::Middleware| m.id == "key").0;
    assert!(format!("{key:?}").contains("s3cret"));

    // Another gateway has no secret to put back.
    let elsewhere = scratch::Dir::new()?;
    let other = started(&elsewhere)?;
    let done = other.import(file, true);
    assert!(
        matches!(&done.refused[..], [key, keyed] if key.starts_with("middleware key: ") && keyed.starts_with("route keyed: "))
    );
    assert!(done.is_success());
    Ok(())
}

#[test]
fn a_rehearsal_refuses_what_the_import_will_and_saves_nothing() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = furnished(&dir)?;
    let before = control.export(true);
    let file = Bundle {
        services: vec![service("new", "http://new:80"), service("bad", "file:///etc/passwd"), service("", "http://x:80")],
        entry_points: vec![entrypoint("web", ":8081"), entrypoint("also", ":8081")],
        middlewares: vec![middleware("key", "headers", &[("set_request_Authorization", PLACEHOLDER)])],
        routes: vec![
            route("one", "new", &[]),
            route("two", "gone", &[]),
            route("three", "app", &["key"]),
            route("one", "app", &[]),
        ],
    };
    let rehearsed = control.rehearse(file.clone(), false);
    let refused: Vec<&str> = rehearsed.refused.iter().filter_map(|why| why.split_once(':')).map(|(what, _)| what).collect();
    assert_eq!(refused, ["service bad", "service ", "entrypoint also", "route two", "route three", "route one"]);
    assert_eq!(control.export(true), before);
    let (created, updated) = control.preview(file.clone());
    assert_eq!((created.services.len(), created.middlewares.len(), updated.middlewares.len()), (3, 0, 1));
    assert_eq!(control.import(file, false), rehearsed);

    let nothing = Bundle { services: vec![service("bad", "file:///x")], ..Bundle::default() };
    assert!(!control.import(nothing, true).is_success());
    assert!(control.import(Bundle::default(), true).is_success());
    Ok(())
}
