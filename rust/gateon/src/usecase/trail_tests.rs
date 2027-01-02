// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! That the audit trail has everything in it, and shows what was done to it.

use std::sync::Arc;

use beerus::{Code, Error, Result};
use gateon_proto::v1;
use stormbreaker::Executor;

use super::Control;
use super::object_tests;
use super::settings_tests::note;
use super::trail::{Note, judge};
use crate::data::{Db, Line, Lines, Start, User, Users};
use crate::domain::audit::now;
use crate::scratch;

const KEY: &str = "the key of the trail";

fn run(db: &Db, statement: &str) -> Result<()> {
    match db {
        Db::Sqlite(db) => db.execute(statement, &[]).map(drop),
        Db::Postgres(db) => db.execute(statement, &[]).map(drop),
    }
    .map_err(Error::internal)
}

fn add(lines: &Lines, id: &str, at: i64) -> Result<()> {
    lines.append(&mut Line { id: id.into(), details: format!("did {id}"), at, ..Line::default() }, Some(KEY))
}

fn checked(lines: &Lines) -> Result<v1::VerifyAuditChainResponse> {
    let (before, entries) = lines.stretch(Start::First, None, 1_000)?.unwrap_or_else(|| unreachable!("there is a first"));
    Ok(judge(&before, &entries, false, KEY))
}

#[test]
fn every_change_to_the_trail_shows() -> Result<()> {
    for (done, breaks_at) in [
        ("UPDATE audit_trail SET details = 'did nothing' WHERE id = 'c'", "c"),
        ("UPDATE audit_trail SET at = at + 1 WHERE id = 'c'", "c"),
        ("UPDATE audit_trail SET signature = '' WHERE id = 'c'", "c"),
        ("DELETE FROM audit_trail WHERE id = 'c'", "d"),
        ("DELETE FROM audit_trail WHERE id = 'a'", "b"),
        ("UPDATE audit_trail SET seq = seq + 100 WHERE id = 'b'", "c"),
        (
            "INSERT INTO audit_trail (seq, id, user_id, action, resource, details, at, ip_address, signature, previous_hash) \
             SELECT 100, 'x', user_id, action, resource, details, at, ip_address, signature, previous_hash FROM audit_trail \
             WHERE id = 'e'",
            "x",
        ),
    ] {
        let dir = scratch::Dir::new()?;
        for place in scratch::databases(dir.path())? {
            let db = Db::open(&place, &())?;
            let lines = Lines::new(db.clone());
            for id in ["a", "b", "c", "d", "e"] {
                add(&lines, id, 7)?;
            }
            let whole = checked(&lines)?;
            assert!(whole.intact && whole.complete && whole.checked == 5, "{place:?}: {whole:?}");
            run(&db, done)?;
            let found = checked(&lines)?;
            assert_eq!(found.first_break.map(|b| b.id).as_deref(), Some(breaks_at), "{place:?}: {done}");
            assert!(!found.intact && !found.complete);
        }
    }
    Ok(())
}

#[test]
fn gateways_that_share_a_trail_write_one_chain() -> Result<()> {
    let dir = scratch::Dir::new()?;
    for place in scratch::databases(dir.path())? {
        let lines = Lines::new(Db::open(&place, &())?);
        std::thread::scope(|scope| {
            let writers: Vec<_> = (0..8)
                .map(|writer| {
                    let lines = lines.clone();
                    scope.spawn(move || (0..10).try_for_each(|n| add(&lines, &format!("{writer}-{n}"), now())))
                })
                .collect();
            writers.into_iter().try_for_each(|w| w.join().map_err(|_| Error::internal_msg("a writer panicked"))?)
        })?;
        let found = checked(&lines)?;
        assert!(found.intact && found.checked == 80, "{place:?}: {found:?}");
    }
    Ok(())
}

#[test]
fn a_change_waits_for_the_one_before_it() -> Result<()> {
    let dir = scratch::Dir::new()?;
    for place in scratch::databases(dir.path())? {
        let db = Db::open(&place, &())?;
        let (lines, users) = (Lines::new(db.clone()), Users::new(db));
        for id in ["a", "b"] {
            users.add(&mut User { id: id.into(), username: id.into(), role: "admin".into(), ..User::default() })?;
        }
        std::thread::scope(|scope| {
            let noting = scope.spawn(|| (0..100).try_for_each(|n| add(&lines, &n.to_string(), now())));
            (0..100).try_for_each(|n| users.set_standing("a", "viewer", n % 2 == 0, Vec::new()).map(drop))?;
            noting.join().map_err(|_| Error::internal_msg("the writer panicked"))?
        })
        .map_err(|e: Error| Error::internal_msg(format!("{place:?}: {e}")))?;
    }
    Ok(())
}

#[test]
fn what_was_let_go_in_its_time_is_no_gap() -> Result<()> {
    let dir = scratch::Dir::new()?;
    for place in scratch::databases(dir.path())? {
        let db = Db::open(&place, &())?;
        let lines = Lines::new(db.clone());
        for (id, at) in [("a", 10), ("b", 20), ("c", 30), ("d", 40)] {
            add(&lines, id, at)?;
        }
        let refusal = lines.retire(25, 10, KEY, |_| Err(Error::internal_msg("the disk is full")));
        assert!(refusal.is_err() && checked(&lines)?.checked == 4, "{place:?}: entries went that were not archived");
        assert_eq!(
            lines.retire(25, 10, KEY, |old| {
                assert_eq!(old.iter().map(|l| l.id.as_str()).collect::<Vec<_>>(), ["a", "b"]);
                Ok(())
            })?,
            2
        );
        let found = checked(&lines)?;
        assert!(found.intact && found.checked == 2, "{place:?}: {found:?}");
        assert!(lines.accounts_for(2, "b", KEY)? && !lines.accounts_for(5, "e", KEY)?);
        // All of it, and the chain goes on.
        assert_eq!(lines.retire(100, 10, KEY, |_| Ok(()))?, 2);
        add(&lines, "e", 50)?;
        let found = checked(&lines)?;
        assert!(found.intact && found.checked == 1, "{place:?}: {found:?}");
        add(&lines, "f", 60)?;
        // Whoever deletes entries cannot say that the gateway did.
        run(&db, "DELETE FROM audit_trail WHERE id = 'e'")?;
        run(&db, "UPDATE audit_floor SET seq = 5, signature = (SELECT previous_hash FROM audit_trail WHERE id = 'f')")?;
        assert!(!checked(&lines)?.intact, "{place:?}");
    }
    Ok(())
}

fn kept(control: &Control, change: impl FnOnce(&mut v1::AuditConfig)) -> Result<()> {
    let mut audit = control.config().audit.clone().unwrap_or_default();
    change(&mut audit);
    control.save_settings(v1::GlobalConfig { audit: Some(audit), ..v1::GlobalConfig::default() }, true, note())
}

/// A gateway that signs its trail.
fn started(dir: &scratch::Dir) -> Result<Arc<Control>> {
    let control = object_tests::started(dir)?;
    kept(&control, |a| (a.enabled, a.sign_entries) = (true, true))?;
    Ok(control)
}

fn told(control: &Control) -> Result<Vec<String>> {
    Ok(control.entries(0, 100, "")?.0.into_iter().map(|e| v1::AuditLog::from(e).details).collect())
}

fn verified(control: &Control) -> Result<v1::VerifyAuditChainResponse> {
    control.check_trail(&v1::VerifyAuditChainRequest::default())
}

#[test]
fn the_end_of_the_trail_is_missed() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    for details in ["one", "two", "three"] {
        control.note(Note { details: details.into(), ..note() });
    }
    let found = verified(&control)?;
    assert!(found.intact && !found.tail_missing && !found.tail_anchor_timestamp.is_empty(), "{found:?}");
    let limited = control.check_trail(&v1::VerifyAuditChainRequest { limit: 2, ..v1::VerifyAuditChainRequest::default() })?;
    assert!(limited.intact && !limited.complete && limited.checked == 2);
    let rest = v1::VerifyAuditChainRequest { after_id: limited.next_after_id, ..v1::VerifyAuditChainRequest::default() };
    let rest = control.check_trail(&rest)?;
    assert!(rest.intact && rest.complete && rest.checked == found.checked - 2, "{rest:?}");
    let since = v1::VerifyAuditChainRequest { from: rest.last_timestamp, ..v1::VerifyAuditChainRequest::default() };
    assert_eq!(control.check_trail(&since)?.checked, 1);

    run(&control.database()?, "DELETE FROM audit_trail WHERE details = 'three'")?;
    let found = verified(&control)?;
    assert!(found.tail_missing && !found.intact && found.first_break.is_none(), "{found:?}");
    control.note_check(&found, note());
    assert!(told(&control)?.first().is_some_and(|t| t.contains("newest entries were removed")));
    for asked in [("from", "yesterday", ""), ("after_id", "", "nobody")] {
        let asked = v1::VerifyAuditChainRequest { from: asked.1.into(), after_id: asked.2.into(), ..Default::default() };
        assert!(control.check_trail(&asked).is_err_and(|e| e.code == Code::INVALID));
    }
    Ok(())
}

#[test]
fn the_trail_tells_when_it_is_turned_off_or_moved() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    kept(&control, |a| a.enabled = false)?;
    control.note(Note { details: "unseen".into(), ..note() });
    let all = told(&control)?;
    assert!(all.first().is_some_and(|t| t.contains("audit.enabled from true to false")), "{all:?}");
    kept(&control, |a| a.enabled = true)?;
    assert!(told(&control)?.first().is_some_and(|t| t.contains("from false to true")));

    let count = told(&control)?.len();
    kept(&control, |a| a.database_url = "trail.db".into())?;
    assert!(dir.path().join("trail.db").exists() && told(&control)?.is_empty());
    control.note(Note { details: "elsewhere".into(), ..note() });
    assert_eq!(told(&control)?, ["elsewhere"]);
    assert!(verified(&control)?.intact);
    let refused = kept(&control, |a| a.database_url = "postgres://nobody@127.0.0.1:1/none".into());
    assert!(refused.is_err_and(|e| e.code == Code::INVALID && e.message.contains("127.0.0.1:1")));
    kept(&control, |a| a.database_url = String::new())?;
    // A change of the trail has a line of its own next to that of the save.
    let all = told(&control)?;
    assert_eq!(all.len(), count + 2, "{all:#?}");
    assert!(verified(&control)?.intact);
    Ok(())
}

#[test]
fn entries_are_kept_for_as_long_as_the_settings_say() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    for n in 0..3 {
        control.note(Note { details: format!("old {n}"), ..note() });
    }
    assert_eq!(control.tend_trail()?, 0);
    // A trail whose clock was ten days behind.
    let db = control.database()?;
    run(&db, "DELETE FROM audit_trail")?;
    let lines = Lines::new(db);
    for id in ["a", "b"] {
        add(&lines, id, now() - 10 * 86_400_000_000)?;
    }
    add(&lines, "c", now())?;
    kept(&control, |a| (a.retention_days, a.archive_on_retention) = (7, true))?;
    assert_eq!(control.tend_trail()?, 2);
    let [file] = &control.archives()?[..] else { return Err(Error::internal_msg("there should be one archive")) };
    let archived = control.archived_entries(&file.filename)?;
    assert_eq!(archived.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(control.entries(0, 0, "did C")?.1, 1);
    Ok(())
}

#[test]
fn refused_sign_ins_are_bounded_and_counted() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    for _ in 0..1_000 {
        control.note_refusal(Note { action: "login_failed", details: "no".into(), ..note() });
    }
    let (_, total) = control.entries(0, 1, "login_failed")?;
    assert!((300..400).contains(&total), "{total}");
    Ok(())
}

#[test]
fn a_token_is_told_once() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(&dir)?;
    let asked =
        |name: &str, scope: &str, ttl_days| v1::CreateApiTokenRequest { name: name.into(), scopes: vec![scope.into()], ttl_days };
    for bad in [asked(" ", "metrics:read", 0), asked("x", "metrics:write", 0), asked("x", "metrics:read", -1)] {
        assert!(control.make_api_token(&bad, "ann").is_err_and(|e| e.code == Code::INVALID));
    }
    let made = control.make_api_token(&asked("scraper", "metrics:read", 1), "ann")?;
    let token = made.token.unwrap_or_default();
    assert!(made.secret.starts_with("gateon_tok_") && made.secret.len() == 54, "{}", made.secret.len());
    assert!(!token.expires_at.is_empty() && token.last_used_at.is_empty());
    let listed = control.api_tokens(&v1::ListApiTokensRequest::default())?;
    assert_eq!((listed.total_count, listed.tokens), (1, vec![token.clone()]));
    for n in 1..50 {
        control.make_api_token(&asked(&format!("n{n}"), "metrics:read", 0), "ann")?;
    }
    assert!(control.make_api_token(&asked("one more", "metrics:read", 0), "ann").is_err_and(|e| e.code == Code::CONFLICT));
    control.revoke_api_token(&token.id)?;
    assert!(control.revoke_api_token(&token.id).is_err_and(|e| e.code == Code::NOT_FOUND));
    Ok(())
}
