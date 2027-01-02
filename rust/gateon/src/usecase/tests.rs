// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Accounts from their first password to their last session.

use std::net::IpAddr;

use beerus::{Code, Error, Result};
use gateon_proto::v1;

use super::accounts::Accounts;
use crate::data::Db;
use crate::domain::{fail, totp};
use crate::scratch;

const KEY: &str = "0123456789abcdef0123456789abcdef";
/// A clock that stands still: a step that ends between making a code and
/// checking it would fail a test that is right.
const NOW: i64 = 1_800_000_000;
const PASSWORD: &str = "Conform-Passw0rd!";
const HOME: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

fn each(check: impl Fn(&Accounts) -> Result<()>) -> Result<()> {
    let dir = scratch::Dir::new()?;
    for place in scratch::databases(dir.path())? {
        let mut accounts = Accounts::new(Db::open(&place, &())?, KEY, 2)?;
        accounts.clock = || NOW;
        check(&accounts).map_err(|e| Error::internal_msg(format!("{place:?}: {e}")))?;
    }
    Ok(())
}

fn user(name: &str, role: &str) -> v1::User {
    v1::User { username: name.into(), password: PASSWORD.into(), role: role.into(), ..v1::User::default() }
}

/// An account that has enrolled: its id, its app's secret, its codes and a
/// session.
struct Person {
    id: String,
    secret: String,
    codes: Vec<String>,
    token: String,
}

/// The app's clock runs a step behind here, so a test still has the current
/// code and the next to use.
fn enrolled(accounts: &Accounts, name: &str, role: &str) -> Result<Person> {
    accounts.save(&user(name, role))?;
    let step = accounts.sign_in(name, PASSWORD, HOME)?;
    assert!(!step.user.two_factor_enabled);
    let factor = accounts.enrol(name, PASSWORD, HOME)?;
    let (token, _) = accounts.verify(&step.challenge, &factor.id, &totp::code(&factor.secret, NOW - 30))?;
    Ok(Person { id: factor.id, secret: factor.secret, codes: factor.recovery_codes, token })
}

fn is_signed_in(accounts: &Accounts, token: &str) -> bool {
    accounts.peek(token).is_ok_and(|(session, is_sure)| is_sure || accounts.confirm(&session).is_ok())
}

fn refused<T>(result: Result<T>, code: Code) -> bool {
    result.is_err_and(|e| e.code == code)
}

#[test]
fn a_password_and_a_code_open_a_session_and_neither_alone_does() -> Result<()> {
    each(|accounts| {
        let ann = enrolled(accounts, "ann", "viewer")?;
        assert!(is_signed_in(accounts, &ann.token));
        let step = accounts.sign_in("ann", PASSWORD, HOME)?;
        assert!(step.user.two_factor_enabled && !is_signed_in(accounts, &step.challenge));
        let code = totp::code(&ann.secret, NOW);
        for challenge in ["", "x", &ann.token] {
            assert!(refused(accounts.verify(challenge, &ann.id, &code), *fail::CHALLENGE), "{challenge}");
        }
        assert!(refused(accounts.verify(&step.challenge, &ann.id, "000000"), Code::UNAUTHORIZED));
        assert!(accounts.verify(&step.challenge, &ann.id, &code).is_ok());
        assert!(refused(accounts.verify(&step.challenge, &ann.id, &code), Code::UNAUTHORIZED), "a code was taken twice");
        assert!(refused(accounts.enrol("ann", PASSWORD, HOME), Code::UNAUTHORIZED), "an enrolled account enrolled again");
        Ok(())
    })
}

#[test]
fn a_recovery_code_signs_in_once() -> Result<()> {
    each(|accounts| {
        let ann = enrolled(accounts, "ann", "viewer")?;
        let code = ann.codes.first().cloned().unwrap_or_default().to_lowercase();
        let step = accounts.sign_in("ann", PASSWORD, HOME)?;
        assert!(accounts.verify(&step.challenge, &ann.id, &code).is_ok());
        assert!(refused(accounts.verify(&step.challenge, &ann.id, &code), Code::UNAUTHORIZED));
        Ok(())
    })
}

#[test]
fn wrong_codes_lock_the_second_step() -> Result<()> {
    each(|accounts| {
        let ann = enrolled(accounts, "ann", "viewer")?;
        let step = accounts.sign_in("ann", PASSWORD, HOME)?;
        for _ in 0..5 {
            assert!(refused(accounts.verify(&step.challenge, &ann.id, "000000"), Code::UNAUTHORIZED));
        }
        let right = totp::code(&ann.secret, NOW);
        assert!(refused(accounts.verify(&step.challenge, &ann.id, &right), *fail::LOCKED));
        Ok(())
    })
}

#[test]
fn a_stranger_is_told_nothing_and_kept_out_while_the_owner_is_not() -> Result<()> {
    each(|accounts| {
        enrolled(accounts, "ann", "viewer")?;
        let (wrong, nobody) = (accounts.sign_in("ann", "x", HOME), accounts.sign_in("nobody", "x", HOME));
        assert_eq!(wrong.err().map(|e| e.message), nobody.err().map(|e| e.message));
        for place in 0..5 {
            for _ in 0..4 {
                let _ = accounts.sign_in("ann", "x", IpAddr::from([10, 0, place, 1]));
            }
        }
        assert!(refused(accounts.sign_in("ann", PASSWORD, IpAddr::from([10, 9, 9, 9])), *fail::LOCKED));
        assert!(accounts.sign_in("ann", PASSWORD, HOME).is_ok());
        Ok(())
    })
}

#[test]
fn what_changes_an_account_ends_its_sessions() -> Result<()> {
    each(|accounts| {
        enrolled(accounts, "root", "admin")?;
        for (name, change) in [
            (
                "role",
                (|a, p| a.save(&v1::User { id: p.id.clone(), ..user("role", "operator") }).map(drop))
                    as fn(&Accounts, &Person) -> Result<()>,
            ),
            ("disabled", |a, p| {
                a.save(&v1::User { id: p.id.clone(), disabled: true, password: String::new(), ..user("disabled", "viewer") })
                    .map(drop)
            }),
            ("password", |a, p| a.set_password(&p.id, "Fresh-Passw0rd!", Some(PASSWORD))),
            ("reset", |a, p| a.reset_factor(&p.id).map(drop)),
            ("signed-out", |a, p| a.sign_out(&p.id)),
            ("deleted", |a, p| a.delete(&p.id).map(drop)),
            ("key", |a, _| a.set_session_key("abcdef0123456789abcdef0123456789")),
        ] {
            let person = enrolled(accounts, name, "viewer")?;
            assert!(is_signed_in(accounts, &person.token), "{name}");
            change(accounts, &person)?;
            assert!(!is_signed_in(accounts, &person.token), "{name}");
        }
        assert!(refused(accounts.sign_in("disabled", PASSWORD, HOME), *fail::DISABLED));
        assert!(refused(accounts.sign_in("disabled", "x", HOME), Code::UNAUTHORIZED));
        Ok(())
    })
}

#[test]
fn whoever_has_the_host_gets_back_in_and_nobody_else_stays() -> Result<()> {
    each(|accounts| {
        let (root, thief) = (enrolled(accounts, "root", "admin")?, enrolled(accounts, "thief", "admin")?);
        // What a thief would have done to the owner.
        accounts.save(&v1::User { id: root.id.clone(), disabled: true, ..user("root", "viewer") })?;
        for _ in 0..5 {
            accounts.users.charge(&root.id, NOW, NOW + 900)?;
        }
        assert!(refused(accounts.recover("rot", false), Code::NOT_FOUND));
        assert!(is_signed_in(accounts, &thief.token));
        let back = accounts.recover("root", false)?;
        assert!(!back.is_new && back.ended == 2);
        assert!(!is_signed_in(accounts, &thief.token));
        assert!(accounts.sign_in("root", PASSWORD, HOME).is_err());
        let step = accounts.sign_in("root", &back.password, HOME)?;
        assert!(step.user.role == "admin" && !step.user.two_factor_enabled && step.user.two_factor_pending);
        let factor = accounts.enrol("root", &back.password, HOME)?;
        accounts.verify(&step.challenge, &factor.id, &totp::code(&factor.secret, NOW))?;
        let other = accounts.recover("ann", true)?;
        assert!(other.is_new && other.password != back.password);
        assert_eq!(accounts.sign_in("ann", &other.password, HOME)?.user.role, "admin");
        Ok(())
    })
}

#[test]
fn a_second_factor_comes_over_from_the_key_before() -> Result<()> {
    const NEXT: &str = "abcdef0123456789abcdef0123456789";
    let dir = scratch::Dir::new()?;
    for place in scratch::databases(dir.path())? {
        let before = {
            let mut accounts = Accounts::new(Db::open(&place, &())?, KEY, 2)?;
            accounts.clock = || NOW;
            accounts
        };
        let ann = enrolled(&before, "ann", "viewer")?;
        before.save(&user("new", "viewer"))?;
        let mut accounts = Accounts::new(Db::open(&place, &())?, NEXT, 2)?;
        accounts.clock = || NOW;
        assert!(accounts.settle_factors(Some("short")).is_err_and(|e| e.message.contains("GATEON_PREVIOUS_SESSION_KEY")));
        assert_eq!(accounts.settle_factors(None)?, (0, 1));
        assert_eq!(accounts.settle_factors(Some("another key of thirty-two bytes!"))?, (0, 1));
        assert_eq!(accounts.settle_factors(Some(KEY))?, (1, 0));
        assert_eq!(accounts.settle_factors(None)?, (0, 0));
        let step = accounts.sign_in("ann", PASSWORD, HOME)?;
        accounts.verify(&step.challenge, &ann.id, &totp::code(&ann.secret, NOW))?;
        // A session that the key before signed is none.
        assert!(!is_signed_in(&accounts, &ann.token));
    }
    Ok(())
}

#[test]
fn a_second_factor_outlives_its_key_and_its_replacement_is_staged() -> Result<()> {
    each(|accounts| {
        let ann = enrolled(accounts, "ann", "viewer")?;
        accounts.set_session_key("abcdef0123456789abcdef0123456789")?;
        let sign_in = |secret: &str, at: i64| {
            let step = accounts.sign_in("ann", PASSWORD, HOME)?;
            accounts.verify(&step.challenge, &ann.id, &totp::code(secret, at))
        };
        let (token, _) = sign_in(&ann.secret, NOW)?;
        assert!(refused(accounts.enrol_again(&ann.id, "x"), Code::UNAUTHORIZED));
        let new = accounts.enrol_again(&ann.id, PASSWORD)?;
        assert!(is_signed_in(accounts, &token));
        let (token, _) = accounts.verify(&new.challenge, &ann.id, &totp::code(&new.secret, NOW + 30))?;
        assert!(is_signed_in(accounts, &token));
        assert!(refused(accounts.verify(&new.challenge, &ann.id, "000000"), *fail::CHALLENGE));
        Ok(())
    })
}

#[test]
fn what_will_not_do_is_refused() -> Result<()> {
    each(|accounts| {
        let root = enrolled(accounts, "root", "admin")?;
        for (user, code) in [
            (user("x", "owner"), Code::INVALID),
            (user(" ", "viewer"), Code::INVALID),
            (user("root", "viewer"), Code::CONFLICT),
            (v1::User { password: "short".into(), ..user("y", "viewer") }, Code::INVALID),
            (v1::User { id: "unknown".into(), ..user("y", "viewer") }, Code::NOT_FOUND),
            (v1::User { id: root.id.clone(), ..user("root", "viewer") }, Code::CONFLICT),
        ] {
            assert!(refused(accounts.save(&user), code), "{user:?}");
        }
        assert!(refused(accounts.delete(&root.id), Code::CONFLICT));
        let listed = accounts.list(&v1::ListUsersRequest::default())?;
        assert_eq!(listed.total_count, 1);
        assert!(
            listed.users.iter().all(|u| u.password.is_empty() && u.two_factor_secret.is_empty() && u.recovery_codes.is_empty())
        );
        Ok(())
    })
}
