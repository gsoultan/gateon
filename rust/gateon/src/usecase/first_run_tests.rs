// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Setting a gateway up, and what is there when it starts again.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use beerus::{Code, Result};
use gateon_proto::v1;

use super::Control;
use crate::config::{Env, Files};
use crate::data::Place;
use crate::domain::fail;
use crate::scratch;

pub const KEY: &str = "0123456789abcdef0123456789abcdef";
const PASSWORD: &str = "Conform-Passw0rd!";

/// The environment of a gateway that lives in `dir`.
pub fn env(dir: &Path) -> Result<Env> {
    let mut env = Env::read()?;
    env.data_dir = dir.to_owned();
    env.files = Files::find(|_, name| dir.join(name));
    env.setup_token = None;
    env.encryption_key = None;
    Ok(env)
}

fn request(control: &Control) -> v1::SetupRequest {
    v1::SetupRequest {
        admin_username: "root".into(),
        admin_password: PASSWORD.into(),
        paseto_secret: KEY.into(),
        setup_token: control.setup_token().unwrap_or_default(),
        ..v1::SetupRequest::default()
    }
}

fn started(dir: &Path) -> Result<Arc<Control>> {
    Control::open(env(dir)?)
}

#[test]
fn a_gateway_is_set_up_once_and_stays_so() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let control = started(dir.path())?;
    let token = dir.path().join("setup-token");
    assert!(control.is_setup_required());
    assert_eq!(fs::read_to_string(&token)?.trim(), request(&control).setup_token);
    for (name, change) in [
        ("token", (|r| r.setup_token = "guess".into()) as fn(&mut v1::SetupRequest)),
        ("32 characters", |r| r.paseto_secret = "short".into()),
        ("password", |r| r.admin_password = "password".into()),
        ("data directory", |r| r.database_url = "/tmp/elsewhere.db".into()),
        ("port", |r| r.management_port = "http".into()),
    ] {
        let mut refused = request(&control);
        change(&mut refused);
        let why = control.setup(&refused).err().map(|e| e.message).unwrap_or_default();
        assert!(why.contains(name), "{name}: {why}");
        assert!(!control.is_setup_required() || !env(dir.path())?.files.global.exists(), "{name}: something was saved");
        assert!(control.is_setup_required(), "{name}");
    }
    control.setup(&request(&control))?;
    assert!(!token.exists() && !control.is_setup_required());
    assert!(control.setup(&request(&control)).is_err_and(|e| e.code == *fail::SET_UP));
    assert!(control.test_database(&request(&control)).is_err_and(|e| e.code == Code::FORBIDDEN));
    let config = control.config();
    assert!(config.auth.as_ref().is_some_and(|a| a.enabled && a.paseto_secret == KEY));
    assert!(config.audit.as_ref().is_some_and(|a| a.sign_entries && a.signature_key.len() == 64));

    let again = started(dir.path())?;
    assert!(!again.is_setup_required() && !token.exists());
    again.accounts()?.sign_in("root", PASSWORD, [192, 0, 2, 1].into())?;
    Ok(())
}

#[test]
fn a_configured_database_is_kept() -> Result<()> {
    let dir = scratch::Dir::new()?;
    fs::write(dir.path().join("global.json"), format!(r#"{{"auth": {{"paseto_secret": "{KEY}", "database_url": "kept.db"}}}}"#))?;
    let control = started(dir.path())?;
    let status = control.setup_status("");
    assert!(status.required && status.database_configured && status.database_description.is_empty(), "{status:?}");
    assert!(control.setup_status(&request(&control).setup_token).database_description.ends_with("kept.db"));
    let other = v1::SetupRequest { database_url: "other.db".into(), ..request(&control) };
    assert!(control.setup(&other).is_err_and(|e| e.message.contains("kept.db")));
    control.setup(&request(&control))?;
    assert!(!dir.path().join("other.db").exists() && dir.path().join("kept.db").exists());
    Ok(())
}

#[test]
fn setup_works_on_every_engine() -> Result<()> {
    let dir = scratch::Dir::new()?;
    for place in scratch::databases(dir.path())? {
        let home = scratch::Dir::new()?;
        let control = started(home.path())?;
        let url = match &place {
            Place::Postgres(url) => url.clone(),
            Place::Sqlite(_) => "chosen.db".into(),
        };
        let chosen = v1::SetupRequest { database_url: url, ..request(&control) };
        control.test_database(&chosen)?;
        control.setup(&chosen)?;
        started(home.path())?.accounts()?.sign_in("root", PASSWORD, [192, 0, 2, 1].into())?;
    }
    Ok(())
}

#[test]
fn a_database_that_is_down_is_not_a_gateway_to_set_up() -> Result<()> {
    let dir = scratch::Dir::new()?;
    let url = "postgres://gateon@127.0.0.1:1/none";
    fs::write(dir.path().join("global.json"), format!(r#"{{"auth": {{"paseto_secret": "{KEY}", "database_url": "{url}"}}}}"#))?;
    let control = started(dir.path())?;
    assert!(!control.is_setup_required() && control.why_degraded().is_some() && !dir.path().join("setup-token").exists());
    assert!(control.accounts().is_err_and(|e| e.code == Code::UNAVAILABLE));
    assert!(control.setup(&request(&control)).is_err_and(|e| e.code == *fail::SET_UP));
    Ok(())
}

#[test]
fn files_begin_a_database_and_then_it_leads() -> Result<()> {
    let dir = scratch::Dir::new()?;
    fs::write(dir.path().join("global.json"), format!(r#"{{"auth": {{"paseto_secret": "{KEY}"}}}}"#))?;
    fs::write(dir.path().join("tls_options.json"), r#"[{"id": "old", "name": "Old", "min_tls_version": "TLS1.2"}]"#)?;
    let ids = |control: &Control| {
        let (found, total) = control.objects(0, 0, "", |_: &v1::TLSOption| true);
        assert_eq!(usize::try_from(total).ok(), Some(found.len()));
        found.into_iter().map(|o| o.id).collect::<Vec<_>>()
    };
    let control = started(dir.path())?;
    assert_eq!(ids(&control), ["old"]);
    let new = control.save_object(v1::TLSOption { name: "New".into(), ..v1::TLSOption::default() }, true)?;
    assert!(!new.id.is_empty());
    assert!(control.save_object(v1::TLSOption { min_tls_version: "SSL3".into(), ..v1::TLSOption::default() }, true).is_err());
    assert!(control.save_object(v1::TLSOption { id: "a/b".into(), ..v1::TLSOption::default() }, true).is_err());
    control.delete_object::<v1::TLSOption>("old")?;
    assert_eq!(ids(&control), [new.id.as_str()]);
    assert_eq!(control.objects(0, 1, "NEW", |_: &v1::TLSOption| true).1, 1);
    assert!(control.objects(1, 1, "", |_: &v1::TLSOption| true).0.is_empty());
    assert_eq!(ids(&*started(dir.path())?), [new.id.as_str()]);
    control.delete_object::<v1::TLSOption>(&new.id)?;
    assert!(ids(&*started(dir.path())?).is_empty(), "what was deleted came back from the file");

    let broken = scratch::Dir::new()?;
    fs::write(broken.path().join("global.json"), format!(r#"{{"auth": {{"paseto_secret": "{KEY}"}}}}"#))?;
    fs::write(broken.path().join("routes.json"), r#"[{"id": "a"}, {"id": "a"}]"#)?;
    assert!(started(broken.path())?.why_degraded().is_some_and(|why| why.contains("routes.json")));
    Ok(())
}

/// The session of a new account with a second factor.
pub fn signed_in(control: &Control, name: &str, role: &str) -> Result<String> {
    let password = "Conform-Passw0rd!";
    let accounts = control.accounts()?;
    accounts.save(&v1::User { username: name.into(), password: password.into(), role: role.into(), ..v1::User::default() })?;
    let made = accounts.enrol(name, password, [127, 0, 0, 1].into())?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let code = crate::domain::totp::code(&made.secret, i64::try_from(now).unwrap_or(0));
    Ok(accounts.verify(&made.challenge, &made.id, &code)?.0)
}

#[test]
fn an_account_is_believed_for_as_long_as_the_operator_says() -> Result<()> {
    let is_believed = |believed| {
        let dir = scratch::Dir::new()?;
        let control = super::object_tests::started_in(&dir, |env| env.believed = believed)?;
        let token = signed_in(&control, "ann", "admin")?;
        let accounts = control.accounts()?;
        accounts.confirm(&accounts.peek(&token)?.0)?;
        accounts.peek(&token).map(|(_, is_enough)| is_enough)
    };
    assert!(is_believed(std::time::Duration::from_secs(30))? && !is_believed(std::time::Duration::ZERO)?);
    Ok(())
}
